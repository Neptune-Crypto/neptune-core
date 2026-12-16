pub mod block_selector;
pub mod blockchain_state;
pub mod claim_error;
pub mod light_state;
pub(crate) mod light_state_catch_up;
pub mod mining;
pub mod networking_state;
pub mod peers;
pub(crate) mod pending_requests;
pub mod sync_status;
pub(crate) mod tip_search;
pub mod transaction;
pub mod utxo_validitor;
pub mod wallet;

// GlobalState-coupled mempool tests
#[cfg(test)]
mod archival_state_tests;

#[cfg(test)]
mod mempool_tests;

use std::cmp::max;
use std::collections::HashMap;
use std::collections::HashSet;
use std::ops::Deref;
use std::ops::DerefMut;
use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;

use anyhow::bail;
use anyhow::ensure;
use anyhow::Result;
use blockchain_state::BlockchainArchivalState;
use blockchain_state::BlockchainState;
use itertools::Itertools;
use light_state::LightState;
use mining::block_proposal::BlockProposal;
use mining::mining_state::MiningState;
use mining::mining_status::ComposingWorkInfo;
use mining::mining_status::GuessingWorkInfo;
use mining::mining_status::MiningStatus;
use neptune_consensus::block::block_header::BlockHeader;
use neptune_consensus::block::block_header::BlockHeaderWithBlockHashWitness;
use neptune_consensus::block::guesser_receiver_data::GuesserReceiverData;
use neptune_consensus::block::mutator_set_update::MutatorSetUpdate;
use neptune_consensus::block::Block;
use neptune_consensus::block::ComposerWitness;
use neptune_consensus::chaintx::link_tx::LinkTx;
use neptune_consensus::consensus_rule_set::ConsensusRuleSet;
use neptune_consensus::proof_abstractions::tx_proving_capability::TxProvingCapability;
use neptune_consensus::transaction::primitive_witness::PrimitiveWitness;
use neptune_consensus::transaction::transaction_kernel::TransactionKernel;
use neptune_consensus::transaction::validity::neptune_proof::NeptuneProof;
use neptune_consensus::transaction::validity::proof_collection::ProofCollection;
use neptune_consensus::transaction::validity::single_proof::single_proof_claims_agree;
use neptune_consensus::transaction::Transaction;
use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;
use neptune_database::storage::storage_schema::traits::StorageWriter as SW;
use neptune_database::storage::storage_vec::traits::*;
use neptune_locks::tokio as sync_tokio;
use neptune_locks::tokio::AtomicRwReadGuard;
use neptune_locks::tokio::AtomicRwWriteGuard;
use neptune_mempool::mempool::Mempool;
use neptune_mempool::mempool_update_job::MempoolUpdateJob;
use neptune_mempool::transaction_kernel_id::TransactionKernelId;
use neptune_mempool::transaction_kernel_id::Txid;
use neptune_mempool::tx_upgrade_filter::TxUpgradeFilter;
use neptune_mempool::upgrade_incentive::UpgradeIncentive;
use neptune_mempool::upgrade_priority::UpgradePriority;
use neptune_mutator_set::mutator_set_accumulator::MutatorSetAccumulator;
use neptune_mutator_set::removal_record::absolute_index_set::AbsoluteIndexSet;
use neptune_mutator_set::removal_record::RemovalRecord;
use neptune_p2p::peer::handshake_data::HandshakeData;
use neptune_p2p::peer::handshake_data::VersionString;
use neptune_p2p::peer::transfer_block::TransferBlock;
use neptune_p2p::peer::SyncChallenge;
use neptune_p2p::peer::SyncChallengeResponse;
use neptune_p2p::peer::SYNC_CHALLENGE_POW_WITNESS_LENGTH;
use neptune_primitives::announcement_flag::AnnouncementFlag;
use neptune_primitives::block_height::BlockHeight;
use neptune_primitives::data_directory::DataDirectory;
use neptune_primitives::difficulty_control::ProofOfWork;
use neptune_primitives::timestamp::Timestamp;
use neptune_wallet::address::encrypted_utxo_notification::EncryptedUtxoNotification;
use neptune_wallet::address::ReceivingAddress;
use neptune_wallet::address::SpendingKey;
use neptune_wallet::coin_with_possible_timelock::CoinWithPossibleTimeLock;
use neptune_wallet::coinbase_distribution::CoinbaseDistribution;
use neptune_wallet::composer_parameters::ComposerParameters;
use neptune_wallet::expected_utxo::UtxoNotifier;
use neptune_wallet::incoming_utxo::IncomingUtxo;
use neptune_wallet::incoming_utxo::IncomingUtxoRecoveryData;
use neptune_wallet::unlocked_utxo::TxInputs;
use neptune_wallet::unlocked_utxo::UnlockedUtxo;
use neptune_wallet::wallet_entropy::WalletEntropy;
use neptune_wallet::wallet_file::WALLET_INCOMING_SECRETS_FILE_NAME;
use networking_state::NetworkingState;
use num_traits::Zero;
use peers::Peers;
use pending_requests::PendingRequests;
use tasm_lib::triton_vm::prelude::*;
use tasm_lib::twenty_first::prelude::Mmr;
use tasm_lib::twenty_first::tip5::digest::Digest;
use tracing::debug;
use tracing::error;
use tracing::info;
use tracing::trace;
use tracing::warn;
use transaction::chained_tx_artifacts::ChainedTxArtifacts;
use transaction::link_tx_artifacts::LinkTxArtifacts;
use transaction::tx_creation_artifacts::TxCreationArtifacts;
use transaction::tx_creation_artifacts::TxCreationArtifactsError;
use wallet::wallet_state::WalletState;
use wallet::wallet_status::WalletStatus;

use crate::api;
use crate::application::config::cli_args;
use crate::application::config::node_type::NodeType;
use crate::application::loops::channel::ClaimUtxoData;
use crate::application::loops::main_loop::proof_upgrader::ProofCollectionToSingleProof;
use crate::application::loops::main_loop::proof_upgrader::UpdateMutatorSetDataJob;
use crate::application::loops::main_loop::proof_upgrader::SEARCH_DEPTH_FOR_BLOCKS_FOR_MS_UPDATE;
use crate::state::claim_error::ClaimError;
use crate::state::mining::block_proposal::BlockProposalRejectError;
use crate::state::tip_search::TipSearch;
use crate::state::utxo_validitor::UtxoValidator;
use crate::state::wallet::input_candidate::InputCandidate;
use crate::state::wallet::monitored_utxo::MonitoredUtxo;
use crate::state::wallet::monitored_utxo::MonitoredUtxoSpentStatus;
use crate::state::wallet::monitored_utxo_state::MonitoredUtxoState;
use crate::state::wallet::rusty_wallet_database::MonitoredUtxoInsertResult;
use crate::state::wallet::sent_transaction::SentTransaction;
use crate::state::wallet::wallet_db_tables::StrongUtxoKey;
use crate::time_fn_call_async;
use crate::ArchivalState;
use crate::RPCServerToMain;
use crate::WalletFileContext;
use crate::VERSION;

/// `GlobalStateLock` holds a
/// [`tokio::AtomicRw`](neptune_locks::tokio::AtomicRw)
/// ([`RwLock`](tokio::sync::RwLock)) over [`GlobalState`].
///
/// Conceptually** all reads and writes of application state
/// require acquiring this lock.
///
/// Having a single lock is useful for a few reasons:
///  1. Enables write serialization over all application state.
///     (blockchain, mempool, wallet, global flags)
///  2. Readers see a consistent view of data.
///  3. makes it easy to reason about locking.
///  4. simplifies the codebase.
///
/// The primary drawback is that long write operations can
/// block readers.  As such, every effort should be made to keep
/// write operations as short as possible, though
/// correctness/atomicity have first priority.
///
/// Using an `RwLock` is beneficial for concurrency vs using a `Mutex`.
/// Readers do not block eachother.  Only a writer blocks readers.
/// See [`RwLock`](std::sync::RwLock) docs for details.
///
/// ** unless some type uses interior mutability.  We have made
/// efforts to eradicate interior mutability in this crate.
///
/// Usage conventions:
///
/// ```text
///
/// // property naming:
/// struct Foo {
///     global_state_lock: GlobalStateLock
/// }
///
/// // read guard naming:
/// let global_state = foo.global_state_lock.lock_guard().await;
///
/// // write guard naming:
/// let global_state_mut = foo.global_state_lock.lock_guard_mut().await;
/// ```
///
/// These conventions make it easy to distinguish read access from write
/// access when reading and reviewing code.
///
/// When using a read-guard or write-guard, always drop it as soon as possible.
/// Failure to do so can result in poor concurrency or deadlock.
///
/// Deadlocks are generally not hard to track down.  Lock events are traced.
/// The app log records each `TryAcquire`, `Acquire` and `Release` event
/// when run with `RUST_LOG='info,neptune_cash=trace'`.
///
/// If a deadlock has occurred, the log will end with a `TryAcquire` event
/// (read or write) and just scroll up to find the previous `Acquire` for
/// write event to see which thread is holding the lock.
#[derive(Debug, Clone)]
pub struct GlobalStateLock {
    global_state_lock: sync_tokio::AtomicRw<GlobalState>,

    /// The `cli_args::Args` are read-only and accessible by all tasks/threads.
    cli: cli_args::Args,

    // holding this sender here enables it be used by the tx_initiator rust API
    // for broadcasting Tx as well as the RPC API.
    // (we might consider renaming the channel.)
    rpc_server_to_main_tx: tokio::sync::mpsc::Sender<RPCServerToMain>,

    /// A cache for the synchronous handshake getter, used as a fallback when
    /// syncly acquiring the read lock on `global_state_lock` fails.
    handshake_cache: Arc<std::sync::RwLock<HandshakeData>>,

    /// Objects announced by peers that have been requested but not yet
    /// received. Shared by all peer tasks so that an object announced by many
    /// peers is downloaded only once. Kept outside the state lock to prevent
    /// crowding on the global state since peer loops take this lock on each
    /// announcement.
    pending_requests: Arc<std::sync::Mutex<PendingRequests>>,

    /// The connected peers and their standings. Needs no global lock.
    peers: Arc<Peers>,
}

impl GlobalStateLock {
    pub(crate) fn from_global_state(
        global_state: GlobalState,
        rpc_server_to_main_tx: tokio::sync::mpsc::Sender<RPCServerToMain>,
        peers: Peers,
    ) -> Self {
        let cli = global_state.cli.clone();
        let initial_handshake_cache = global_state.get_own_handshakedata();
        let handshake_cache = Arc::new(std::sync::RwLock::new(initial_handshake_cache));
        let global_state_lock = sync_tokio::AtomicRw::from((
            global_state,
            Some("GlobalState"),
            Some(crate::LOG_TOKIO_LOCK_EVENT_CB),
        ));

        Self {
            global_state_lock,
            cli,
            rpc_server_to_main_tx,
            handshake_cache,
            pending_requests: Arc::new(std::sync::Mutex::new(PendingRequests::default())),
            peers: Arc::new(peers),
        }
    }

    /// The connected peers and their standings. Needs no global lock.
    pub fn peers(&self) -> &Peers {
        &self.peers
    }

    /// Access the registry of pending requests. The guard must not be held
    /// across an `await`.
    pub(crate) fn pending_requests(&self) -> std::sync::MutexGuard<'_, PendingRequests> {
        self.pending_requests
            .lock()
            .expect("the registry of pending requests cannot panic while locked")
    }

    /// Fetches handshake data synchronously.
    ///
    /// Tries to update the cache from the async mutex via `try_lock`. If
    /// successful, update the cache. If busy, returns the cached version
    /// immediately.
    ///
    /// This function is for obtaining the node's
    /// [`HandshakeData`](neptune_p2p::peer::handshake_data) without
    /// immediately (*i.e.*, without blocking) in a synchronous environment.
    /// In other cases, call [`GlobalState::get_own_handshakedata`] instead.
    pub(crate) fn get_own_handshakedata_sync(&self) -> HandshakeData {
        // Happy path: we obtain the read lock on global state.
        if let Ok(global_state) = self.global_state_lock.try_lock_guard() {
            let mut handshake_data = global_state.get_own_handshakedata();

            // Update the cache.
            // Note about concurrency: `write()` only blocks if another thread
            // is currently writing (which should be rare).
            if let Ok(mut cache) = self.handshake_cache.write() {
                *cache = handshake_data;
            }

            handshake_data.timestamp = SystemTime::now();
            return handshake_data;
        }

        // Fallback: Read from cache.
        // Note about concurrency: `read()` allows multiple concurrent readers.
        // However, `read()` blocks if the write lock is currently being held.
        // Besides being rare, this event implies that some other thread also
        // executing `get_own_handshakedata_sync` simultaneously *did* manage to
        // get the `global_state` read lock. Doubly rare. In this event, the
        // lock is released (and `read()` allowed to continue) as soon as the
        // new `handshake_data` is stored in the cache -- a matter of
        // microseconds at most.
        let mut handshake_data = *self.handshake_cache.read().expect("Lock poisoned");

        handshake_data.timestamp = SystemTime::now();
        handshake_data
    }

    // check if mining
    pub async fn mining(&self) -> bool {
        self.lock(|s| match s.mining_state.mining_status {
            MiningStatus::Guessing(_) => true,
            MiningStatus::Composing(_) => true,
            MiningStatus::Inactive => false,
        })
        .await
    }

    pub async fn set_mining_status_to_inactive(&mut self) {
        self.lock_guard_mut().await.mining_state.mining_status = MiningStatus::Inactive;
        tracing::debug!("set mining status: inactive");
    }

    /// Indicate if we are guessing and what our hashrate is, if it's available.
    pub async fn set_mining_status_to_guessing(
        &mut self,
        block: &Block,
        guesses_per_second: Option<u64>,
    ) {
        let now = SystemTime::now();
        let block_info = GuessingWorkInfo::new(now, block, guesses_per_second);
        self.lock_guard_mut().await.mining_state.mining_status = MiningStatus::Guessing(block_info);
        tracing::debug!("set mining status: guessing");
    }

    /// Indicate if we are composing
    pub async fn set_mining_status_to_composing(&mut self) {
        let now = SystemTime::now();
        let work_info = ComposingWorkInfo::new(now);
        self.lock_guard_mut().await.mining_state.mining_status = MiningStatus::Composing(work_info);
        tracing::debug!("set mining status: composing");
    }

    // persist wallet state to disk
    pub async fn persist_wallet(&mut self) -> Result<()> {
        self.lock_guard_mut().await.persist_wallet().await
    }

    // flush databases (persist to disk)
    pub async fn flush_databases(&mut self) -> Result<()> {
        self.lock_guard_mut().await.flush_databases().await?;
        self.peers.flush().await;
        Ok(())
    }

    /// access the public Api in mutable context
    pub fn api_mut(&mut self) -> api::Api {
        self.clone().into()
    }

    /// access the public Api type in immutable context
    pub fn api(&self) -> api::Api {
        self.clone().into()
    }

    /// store a block (non coinbase)
    pub async fn set_new_tip(&mut self, new_block: Block) -> Result<Vec<MempoolUpdateJob>> {
        self.lock_guard_mut().await.set_new_tip(new_block).await
    }

    /// resync membership proofs
    pub async fn resync_membership_proofs(&mut self) -> Result<()> {
        self.lock_guard_mut().await.resync_membership_proofs().await
    }

    pub async fn prune_abandoned_monitored_utxos(
        &mut self,
        block_depth_threshold: usize,
    ) -> Result<usize> {
        self.lock_guard_mut()
            .await
            .prune_abandoned_monitored_utxos(block_depth_threshold)
            .await
    }

    /// Return the read-only arguments set at startup.
    #[inline]
    pub fn cli(&self) -> &cli_args::Args {
        &self.cli
    }

    /// retrieve sender for channel from RPC to main loop
    ///
    /// note that the tx_initiator API now uses this sender also.
    pub(crate) fn rpc_server_to_main_tx(&self) -> tokio::sync::mpsc::Sender<RPCServerToMain> {
        self.rpc_server_to_main_tx.clone()
    }

    /// Validate all historical, canonical blocks.
    ///
    /// Locks: Takes read-locks to read the blocks from the archival state.
    /// Releases locks after each validation such that this method does not
    /// block the entire application. In other words: A new tip can be set while
    /// this method is running.
    pub async fn revalidate_canonical_chain(
        &self,
        mut first: BlockHeight,
        last: BlockHeight,
    ) -> Result<()> {
        if first.is_genesis() && last.is_genesis() {
            return Ok(());
        }

        let start_height_previous = match first.previous() {
            Some(prev) => prev,
            None => {
                first = first.next();
                BlockHeight::genesis()
            }
        };

        ensure!(first <= last, "Must be called with a non-empty range");

        let Some(mut previous) = self
            .lock_guard()
            .await
            .chain
            .archival_state()
            .canonical_block_by_height(start_height_previous)
            .await
        else {
            bail!("Previous block must be known. height {start_height_previous} is not known. Nothing to do.");
        };

        let network = self.cli.network;
        let now = Timestamp::now();
        for height in first.value()..=last.value() {
            let height: BlockHeight = height.into();
            let block = self
                .lock_guard()
                .await
                .chain
                .archival_state()
                .canonical_block_by_height(height)
                .await;

            let Some(block) = block else {
                info!("Block of height {height} not known yet. Stopping this check.");
                return Ok(());
            };

            if let Err(err) = block.validate(&previous, now, network).await {
                bail!(
                    "Canonical block of height {height} not valid. Hash: {:x}. Error: {err}",
                    block.hash()
                );
            }

            let has_proof_of_work = block.has_proof_of_work(network, previous.header());
            ensure!(
                has_proof_of_work,
                "Canonical block of height {height} does not satisfy PoW requirement. Hash: {:x}.",
                block.hash()
            );

            if height.value().is_multiple_of(100) {
                info!("Canonical block of height {height} was valid");
            } else {
                debug!("Canonical block of height {height} was valid");
            }

            previous = block;
        }

        info!("All blocks in range {first}..={last} are valid.");

        Ok(())
    }

    /// stores/records a locally-initiated transaction into the global state.
    pub async fn record_own_transaction(
        &mut self,
        tx_artifacts: &TxCreationArtifacts,
    ) -> std::result::Result<(), RecordTransactionError> {
        //
        // verifies that:
        //  1. Self::network matches provided Network.
        //  2. Transaction and TransactionDetails match.
        //  3. Transaction proof is valid, and thus the Tx itself is valid.

        // acquire write-lock
        let mut gsm = self.lock_guard_mut().await;
        let block_height = gsm.chain.tip().header().height;
        let network = gsm.cli().network;
        let consensus_rule_set = ConsensusRuleSet::infer_from(network, block_height);
        tx_artifacts
            .verify(gsm.cli().network, consensus_rule_set)
            .await?;

        // clone is cheap as fields are Arc<T>
        let transaction = tx_artifacts.transaction.clone();
        let details = tx_artifacts.details.clone();

        let utxos_sent_to_self = gsm
            .wallet_state
            .extract_expected_utxos(details.tx_outputs.iter(), UtxoNotifier::Myself);

        // if the tx created offchain expected_utxos we must inform wallet.
        if !utxos_sent_to_self.is_empty() {
            tracing::debug!("add expected utxos");

            // Inform wallet of any expected incoming utxos.  note that this
            // mutates global state.
            gsm.wallet_state
                .add_expected_utxos(utxos_sent_to_self)
                .await;
        }

        tracing::debug!("add sent-transaction to wallet.");

        // inform wallet about the details of this sent transaction, so it
        // can group inputs and outputs together, eg for history purposes.
        let tip_digest = gsm.chain.tip_hash();
        gsm.wallet_state
            .add_sent_transaction(SentTransaction::new(details.as_ref(), tip_digest))
            .await;

        // Populate `outgoing_randomness.dat` with all known `UtxoTriple`s
        // from the transaction.
        for txoutput in tx_artifacts.details.tx_outputs.iter() {
            gsm.wallet_state
                .append_to_outgoing_randomness(&txoutput.utxo_triple())
                .await
                .map_err(|err| {
                    RecordTransactionError::FailedToRecordOutgoingRandomness(err.to_string())
                })?;
        }

        // insert transaction into mempool
        gsm.mempool_insert((*transaction).clone(), UpgradePriority::Critical)
            .await;

        tracing::debug!("flush dbs");
        gsm.flush_databases().await.expect("flushed DBs");

        Ok(())
    }

    /// Record a self-initiated chained transaction: the chain-pipeline analog
    /// of [`Self::record_own_transaction`].
    ///
    /// A chained transaction has no primitive witness, so the caller is
    /// responsible for having validated the link primitive witness it grew
    /// from. No [`SentTransaction`] is recorded, as its data model assumes
    /// confirmed inputs.
    pub(crate) async fn record_own_chained_transaction(
        &mut self,
        tx_artifacts: &ChainedTxArtifacts,
    ) -> std::result::Result<(), RecordTransactionError> {
        // acquire write-lock
        let mut gsm = self.lock_guard_mut().await;
        let block_height = gsm.chain.tip().header().height;
        let network = gsm.cli().network;
        let consensus_rule_set = ConsensusRuleSet::infer_from(network, block_height);

        let transaction = tx_artifacts.transaction.clone();
        let details = tx_artifacts.details.clone();

        if network != details.network {
            return Err(TxCreationArtifactsError::NetworkMismatch.into());
        }
        if !transaction.is_valid(network, consensus_rule_set).await {
            return Err(TxCreationArtifactsError::InvalidProof.into());
        }

        let utxos_sent_to_self = gsm
            .wallet_state
            .extract_expected_utxos(details.tx_outputs.iter(), UtxoNotifier::Myself);
        if !utxos_sent_to_self.is_empty() {
            gsm.wallet_state
                .add_expected_utxos(utxos_sent_to_self)
                .await;
        }

        for txoutput in details.tx_outputs.iter() {
            gsm.wallet_state
                .append_to_outgoing_randomness(&txoutput.utxo_triple())
                .await
                .map_err(|err| {
                    RecordTransactionError::FailedToRecordOutgoingRandomness(err.to_string())
                })?;
        }

        gsm.mempool_insert((*transaction).clone(), UpgradePriority::Critical)
            .await;

        // The insert runs the replacement contest; a transaction that loses
        // it -- e.g. against a conflicting mempool member with a higher fee density
        // -- is refused, and must not be broadcast.
        if gsm.mempool().get(transaction.kernel.txid()).is_none() {
            return Err(RecordTransactionError::RefusedByMempool);
        }

        gsm.flush_databases().await.expect("flushed DBs");

        Ok(())
    }

    /// Record a self-initiated link transaction: the link-valued sibling of
    /// [`Self::record_own_chained_transaction`].
    pub(crate) async fn record_own_link_transaction(
        &mut self,
        tx_artifacts: &LinkTxArtifacts,
    ) -> std::result::Result<(), RecordTransactionError> {
        // acquire write-lock
        let mut gsm = self.lock_guard_mut().await;
        let network = gsm.cli().network;

        let link_tx = tx_artifacts.link_tx.clone();
        let details = tx_artifacts.details.clone();

        if network != details.network {
            return Err(TxCreationArtifactsError::NetworkMismatch.into());
        }

        let utxos_sent_to_self = gsm
            .wallet_state
            .extract_expected_utxos(details.tx_outputs.iter(), UtxoNotifier::Myself);
        if !utxos_sent_to_self.is_empty() {
            gsm.wallet_state
                .add_expected_utxos(utxos_sent_to_self)
                .await;
        }

        for txoutput in details.tx_outputs.iter() {
            gsm.wallet_state
                .append_to_outgoing_randomness(&txoutput.utxo_triple())
                .await
                .map_err(|err| {
                    RecordTransactionError::FailedToRecordOutgoingRandomness(err.to_string())
                })?;
        }

        gsm.mempool_insert_link((*link_tx).clone(), UpgradePriority::Critical)
            .await;

        // The insert runs the replacement contest; a link transaction that
        // loses it -- e.g. against a conflicting mempool member with a higher fee
        // density -- is refused, and must not be broadcast.
        if gsm.mempool().get_link(link_tx.txid()).is_none() {
            return Err(RecordTransactionError::RefusedByMempool);
        }

        gsm.flush_databases().await.expect("flushed DBs");

        Ok(())
    }
}

impl Deref for GlobalStateLock {
    type Target = sync_tokio::AtomicRw<GlobalState>;

    fn deref(&self) -> &Self::Target {
        &self.global_state_lock
    }
}

impl DerefMut for GlobalStateLock {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.global_state_lock
    }
}

#[derive(Debug, Clone, thiserror::Error)]
#[non_exhaustive]
pub enum RecordTransactionError {
    #[error("Invalid transaction: {0}")]
    InvalidTransaction(#[from] TxCreationArtifactsError),

    #[error("Failed to record outgoing randomenss: {0}")]
    FailedToRecordOutgoingRandomness(String),

    #[error("transaction was refused by own mempool; it lost the replacement contest")]
    RefusedByMempool,
}

/// abstracts over lock acquisition types for [GlobalStateLock]
///
/// this enables methods to be written that can accept whatever
/// the caller has.
///
/// such generic methods can be called in series to share an already
/// acquired lock-guard, or to each acquire its own lock-guard
/// in the case of `Lock` variant.
///
/// Example usage:
///
/// ```rust
/// use neptune_cash::state::GlobalState;
/// use neptune_cash::state::GlobalStateLock;
/// use neptune_cash::api::export::StateLock;
/// fn worker(gs: &GlobalState, truth: bool) {
///    // do something with gs and truth.
/// }
///
/// // a callee that accepts &StateLock
/// async fn callee(state_lock: &StateLock<'_>, truth: bool) {
///     match state_lock {
///        StateLock::Lock(gsl) => worker(&*gsl.lock_guard().await, truth),
///        StateLock::ReadGuard(gs) => worker(&gs, truth),
///        StateLock::WriteGuard(gs) => worker(&gs, truth),
///    }
/// }
///
/// // a caller that uses `Lock` variant
/// async fn caller_1(gsl: GlobalStateLock) {
///     // read-lock will be acquired each call.
///     callee(&gsl.clone().into(), true).await;
///     callee(&gsl.clone().into(), false).await;
/// }
///
/// // a caller that uses `ReadLock` variant
/// async fn caller_2(gsl: GlobalStateLock) {
///     // read-lock is acquired only once.
///     let sl = StateLock::from(gsl.lock_guard().await);
///     callee(&sl, true).await;
///     callee(&sl, false).await;
/// }
///
/// // a caller that uses `WriteLock` variant
/// async fn caller_3(mut gsl: GlobalStateLock) {
///     // write-lock is acquired only once.
///     let sl = StateLock::from(gsl.lock_guard_mut().await);
///     callee(&sl, true).await;
///     callee(&sl, false).await;
/// }
///
/// // a caller that uses `ReadLock` variant and calls fn that accept `&GlobalState`
/// async fn caller_4(gsl: GlobalStateLock) {
///     // read-lock is acquired only once.
///     let sl = StateLock::from(gsl.lock_guard().await);
///     callee(&sl, true).await;
///     callee(&sl, false).await;
///
///     // we can pass &GlobalState directly.
///     worker(sl.gs(), true);
///
///     // convert back into a read-guard
///     let gs = sl.into_read_guard();
///     worker(&gs, false);
/// }
/// ```
///
/// example usage as callee: see source of [TxOutputListBuilder::build()](crate::api::tx_initiation::builder::tx_output_list_builder::TxOutputListBuilder::build())
///
/// advanced usage as caller: see source of [TransactionSender::send()](crate::api::tx_initiation::send::TransactionSender::send())
#[derive(Debug)]
pub enum StateLock<'a> {
    /// holds an instance GlobalStateLock. can be used to
    Lock(Box<GlobalStateLock>),
    ReadGuard(AtomicRwReadGuard<'a, GlobalState>),
    WriteGuard(AtomicRwWriteGuard<'a, GlobalState>),
}

impl From<GlobalStateLock> for StateLock<'_> {
    fn from(g: GlobalStateLock) -> Self {
        Self::Lock(Box::new(g))
    }
}

impl From<&GlobalStateLock> for StateLock<'_> {
    fn from(g: &GlobalStateLock) -> Self {
        Self::Lock(Box::new(g.clone())) // cheap Arc clone.
    }
}

impl<'a> From<AtomicRwReadGuard<'a, GlobalState>> for StateLock<'a> {
    fn from(g: AtomicRwReadGuard<'a, GlobalState>) -> Self {
        Self::ReadGuard(g)
    }
}

impl<'a> From<AtomicRwWriteGuard<'a, GlobalState>> for StateLock<'a> {
    fn from(g: AtomicRwWriteGuard<'a, GlobalState>) -> Self {
        Self::WriteGuard(g)
    }
}

impl<'a> StateLock<'a> {
    /// instantiates a `StateLock::ReadGuard`
    pub async fn read_guard(gsl: &'a GlobalStateLock) -> Self {
        Self::ReadGuard(gsl.lock_guard().await)
    }

    /// instantiates a `StateLock::WriteGuard`
    pub async fn write_guard(gsl: &'a mut GlobalStateLock) -> Self {
        Self::WriteGuard(gsl.lock_guard_mut().await)
    }

    /// returns a `GlobalState` reference.
    ///
    /// panics: it is wrong-usage to call this method on a
    /// `Lock` variant, and a panic will occur if this happens.
    pub fn gs(&self) -> &GlobalState {
        match self {
            Self::ReadGuard(g) => g,
            Self::WriteGuard(g) => g,
            Self::Lock(_) => panic!("wrong usage: not a guard"),
        }
    }

    /// converts back into `GlobalStateLock`
    ///
    /// panics: it is wrong-usage to call this method on a
    /// variant other than `Lock`. A panic will occur if this happens.
    pub fn into_lock(self) -> GlobalStateLock {
        match self {
            Self::Lock(g) => *g,
            _ => panic!("wrong usage: not a lock"),
        }
    }

    /// converts back into `AtomicRwReadGuard`
    ///
    /// panics: it is wrong-usage to call this method on a
    /// variant other than `ReadGuard`. A panic will occur if this happens.
    pub fn into_read_guard(self) -> AtomicRwReadGuard<'a, GlobalState> {
        match self {
            Self::ReadGuard(g) => g,
            _ => panic!("wrong usage: not a read guard"),
        }
    }

    /// converts back into `AtomicRwWriteGuard`
    ///
    /// panics: it is wrong-usage to call this method on a
    /// variant other than `WriteGuard`. A panic will occur if this happens.
    pub fn into_write_guard(self) -> AtomicRwWriteGuard<'a, GlobalState> {
        match self {
            Self::WriteGuard(g) => g,
            _ => panic!("wrong usage: not a write guard"),
        }
    }

    /// returns present blockchain tip info.
    pub async fn tip(&self) -> Block {
        match self {
            Self::Lock(gsl) => gsl.lock_guard().await.chain.tip().to_owned(),
            Self::WriteGuard(gsm) => gsm.chain.tip().to_owned(),
            Self::ReadGuard(gs) => gs.chain.tip().to_owned(),
        }
    }

    pub fn cli(&self) -> &cli_args::Args {
        match self {
            Self::Lock(gsl) => gsl.cli(),
            Self::WriteGuard(gsm) => gsm.cli(),
            Self::ReadGuard(gs) => gs.cli(),
        }
    }

    pub async fn with<F, R, Args>(&self, func: F, args: Args) -> R
    where
        F: FnOnce(&GlobalState, Args) -> R,
    {
        match self {
            StateLock::Lock(gsl) => {
                let gs = gsl.lock_guard().await;
                func(&gs, args)
            }
            StateLock::ReadGuard(guard) => func(guard, args),
            StateLock::WriteGuard(guard) => func(guard, args),
        }
    }

    pub async fn with_mut<F, R, Args>(&mut self, func: F, args: Args) -> R
    where
        F: FnOnce(&mut GlobalState, Args) -> R,
    {
        match self {
            StateLock::Lock(gsl) => {
                let mut gsm = gsl.lock_guard_mut().await;
                func(&mut gsm, args)
            }
            StateLock::WriteGuard(guard) => func(&mut *guard, args),
            StateLock::ReadGuard(_) => {
                panic!("with_mut can only be used on Lock or WriteGuard variants.")
            }
        }
    }

    // for calling async callbacks, see macros:
    //  state_lock_call_async
    //  state_lock_call_mut_async
}

/// `GlobalState` handles all state of a Neptune node that is shared across its tasks.
///
/// Some fields are only written to by certain tasks.
#[derive(Debug)]
pub struct GlobalState {
    /// The `WalletState` may be updated by the main task and the RPC server.
    pub wallet_state: WalletState,

    /// The `BlockchainState` may only be updated by the main task.
    pub chain: BlockchainState,

    /// The `NetworkingState` may be updated by both the main task, peer tasks,
    /// and RPC server.
    pub net: NetworkingState,

    /// The `cli_args::Args` are read-only and accessible by all tasks.
    cli: cli_args::Args,

    /// The transaction mempool.
    ///
    /// This field is deliberately **private**. Read access is granted through
    /// the [`GlobalState::mempool`] accessor, which hands out only a shared
    /// `&Mempool`. Mutation must go through the `mempool_*` methods on
    /// [`GlobalState`] (e.g. [`GlobalState::mempool_insert`]), which wrap every
    /// change so the resulting `MempoolEvent`s are broadcast to the wallet and
    /// other consumers. See `mempool_field_is_private` for a test that trips if
    /// this visibility is ever widened.
    mempool: Mempool,

    /// The `mining_state` can be updated by main task, mining task, or RPC server.
    pub mining_state: MiningState,

    /// Force wallet to maintain its own membership proofs. These membership
    /// proofs will otherwise be read from the archival mutator set.
    #[cfg(test)]
    force_wallet_membership_proof_maintance: bool,
}

impl Drop for GlobalState {
    fn drop(&mut self) {
        tracing::debug!("spawning flush db thread");
        std::thread::scope(|s| {
            s.spawn(|| {
                let rt = tokio::runtime::Runtime::new().unwrap();
                rt.block_on(async {
                    tracing::info!("GlobalState is dropping. flushing database");
                    self.flush_databases().await
                })
                .unwrap();
            });
        });
    }
}

impl GlobalState {
    /// Create a new global state object, with an optional overwritten wallet
    /// seed.
    ///
    /// # Panics
    ///
    /// - If injected wallet seed would override an existing seed file.
    pub async fn try_new(
        data_directory: DataDirectory,
        genesis: Block,
        cli: cli_args::Args,
        injected_wallet_seed: Option<WalletEntropy>,
    ) -> Result<Self> {
        // Get wallet object, create various wallet secret files
        let wallet_dir = data_directory.wallet_directory_path();
        DataDirectory::create_dir_if_not_exists(&wallet_dir).await?;

        let wallet_file_context = if let Some(override_seed) = injected_wallet_seed {
            WalletFileContext::new_with_injected_entropy(
                &data_directory.wallet_directory_path(),
                override_seed,
            )?
        } else {
            WalletFileContext::read_from_file_or_create(&data_directory.wallet_directory_path())?
        };
        debug!("Now getting wallet state. This may take a while if the database needs pruning.");
        let wallet_state =
            WalletState::try_new_from_context(&data_directory, wallet_file_context, &cli, &genesis)
                .await?;
        debug!("Got wallet state.");

        Self::try_new_with_wallet_state(data_directory, genesis, cli, wallet_state).await
    }

    /// Initialize a global state with a supplied wallet state.
    async fn try_new_with_wallet_state(
        data_directory: DataDirectory,
        genesis: Block,
        cli: cli_args::Args,
        wallet_state: WalletState,
    ) -> Result<Self> {
        let mut archival_state =
            ArchivalState::new(data_directory.clone(), genesis, cli.utxo_index, cli.network).await;
        debug!("Got archival state");

        // Get latest block. Use hardcoded genesis block if nothing is in
        // database.
        let latest_block: Block = match cli.node_type {
            NodeType::Archival => archival_state.get_tip().await,
            NodeType::Light => match archival_state.recover_tip_from_file().await? {
                Some(tip) => tip,
                None => {
                    // Continue from the block storage, which is not updated
                    // from here on.
                    archival_state.recover().await?;
                    let tip = archival_state.get_tip().await;
                    archival_state.write_tip_file(&tip).await?;
                    tip
                }
            },
        };

        let mut net = NetworkingState::new();
        if cli.node_type == NodeType::Light && latest_block.header().height.is_genesis() {
            // Two peers must offer a tip, unless only one can be connected to.
            let has_single_peer =
                cli.restrict_peers_to_list && cli.peers.len() == 1 || cli.max_num_peers == 1;
            let num_peers_required = if has_single_peer { 1 } else { 2 };
            net.tip_search = Some(TipSearch::new(num_peers_required));
        }

        let mut light_state: LightState = LightState::new(latest_block, cli.network);
        light_state
            .restore_recent_mutator_sets(&data_directory.recent_mutator_sets_file_path())
            .await;
        let chain = BlockchainArchivalState {
            light_state,
            archival_state,
        };
        let chain = BlockchainState::Archival(Box::new(chain));
        let mempool = Mempool::new(cli.max_mempool_size, cli.proving_capability(), chain.tip());

        Ok(Self::new(wallet_state, chain, net, cli, mempool))
    }

    pub fn new(
        wallet_state: WalletState,
        chain: BlockchainState,
        net: NetworkingState,
        cli: cli_args::Args,
        mempool: Mempool,
    ) -> Self {
        Self {
            wallet_state,
            chain,
            net,
            cli,
            mempool,
            mining_state: MiningState::default(),
            #[cfg(test)]
            force_wallet_membership_proof_maintance: false,
        }
    }

    /// Return a seed used to randomize shuffling.
    pub(crate) fn shuffle_seed(&self) -> [u8; 32] {
        let next_block_height = self.chain.tip().header().height.next();
        self.wallet_state
            .wallet_entropy
            .shuffle_seed(next_block_height)
    }

    /// Returns true iff the node does not need to maintain mutator set
    /// membership proofs but can instead rely on the archival state for
    /// membership proofs.
    fn is_true_archival(&self) -> bool {
        let is_archival = self.chain.is_archival_node();

        #[cfg(test)]
        {
            is_archival
                && self.chain.archival_state().tracks_genesis()
                && !self.force_wallet_membership_proof_maintance
        }
        #[cfg(not(test))]
        {
            is_archival
        }
    }

    /// Return the logic used to check the wallet's UTXOs for spend status and
    /// more.
    pub(crate) fn utxo_validator(&'_ self) -> UtxoValidator<'_> {
        if self.chain.is_archival_node() && self.cli.node_type == NodeType::Light {
            UtxoValidator::WithoutBlockHistory(self.chain.archival_state())
        } else if self.is_true_archival() {
            UtxoValidator::FullArchival(self.chain.archival_state())
        } else {
            let tip = self.chain.tip_hash();
            let tip_msa = self.chain.tip_mutator_set_after();
            UtxoValidator::Light { tip, tip_msa }
        }
    }

    /// Return the wallet status relative to the current tip.
    pub async fn get_wallet_status_for_tip(&self) -> WalletStatus {
        let validator = self.utxo_validator();
        self.wallet_state.get_wallet_status(&validator).await
    }

    /// Return the [`ConsensusRuleSet`] that applies for current tip.
    pub fn consensus_rule_set(&self) -> ConsensusRuleSet {
        let tip_height = self.chain.tip_height();
        ConsensusRuleSet::infer_from(self.cli().network, tip_height)
    }

    /// The block height in which the latest UTXO was either spent or received.
    /// `None` if this wallet never received a UTXO.
    pub async fn get_latest_balance_height(&self) -> Option<BlockHeight> {
        let (height, time_secs) =
            time_fn_call_async(self.get_latest_balance_height_internal()).await;

        debug!("call to get_latest_balance_height() took {time_secs} seconds");

        height
    }

    /// Rescan all monitored UTXOs for expenditures to set the "spent" status,
    /// indicating if the UTXO was spent or not.
    ///
    /// Never loads the entire block from disk, so performance is good.
    pub async fn rescan_outgoing(&mut self) -> Result<()> {
        /// Return spending status about all UTXOs monitored by the wallet by
        /// inspecting the archival state for applied absolute index sets.
        ///
        /// Returns a mapping from list index into the list of monitored UTXO to
        /// information about the block in which a UTXO was spent. If the list
        /// index is present in the return value, it means that the UTXO was
        /// spent. Does not consider UTXOs that were already marked as spent.
        ///
        /// Returns the block in which a UTXO was spent, if such a block can be
        /// found. If the UTXO was spent but it is not known in which block it
        /// was spent, then the value `None` is returned.
        async fn spend_info(
            state: &GlobalState,
        ) -> HashMap<u64, Option<(Digest, Timestamp, BlockHeight)>> {
            let utxo_index = &state.chain.archival_state().utxo_index;

            let monitored_utxos = state
                .wallet_state
                .wallet_db
                .monitored_utxos()
                .stream_values()
                .await;
            pin_mut!(monitored_utxos); // needed for iteration

            let mut spend_info = HashMap::new();
            let mut mutxo_list_index = -1i64;
            while let Some(mutxo) = monitored_utxos.next().await {
                mutxo_list_index += 1;

                // Was monitored UTXO already marked as spent?
                if !matches!(mutxo.spent, MonitoredUtxoSpentStatus::Unspent) {
                    continue;
                }

                // Is UTXO spent?
                let index_set = mutxo.absolute_indices();
                let spent = state
                    .chain
                    .archival_state()
                    .archival_mutator_set
                    .ams()
                    .absolute_index_set_was_applied(index_set)
                    .await;

                if !spent {
                    continue;
                }

                let spent_in_block = if let Some(utxo_index) = utxo_index {
                    // Only with the UTXO index can we efficiently determine the
                    // block in which the UTXO was spent.
                    let block_height = utxo_index.block_by_index_set(&index_set).await;

                    let Some(block_height) = block_height else {
                        error!(
                        "UTXO was spent according to archival mutator set, but no block could be
                     found in the UTXO index. Try rescanning again later."
                    );
                        continue;
                    };
                    let block_hash = state
                        .chain
                        .archival_state()
                        .archival_block_mmr
                        .ammr()
                        .try_get_leaf(block_height.value())
                        .await
                        .expect("Known block height must have block hash");
                    let block_timestamp = state
                        .chain
                        .archival_state()
                        .get_block_header(block_hash)
                        .await
                        .expect("Known block hash must have block header")
                        .timestamp;

                    Some((block_hash, block_timestamp, block_height))
                } else {
                    // One could still determine that the UTXO was spent by
                    // iterating through all blocks and checking their applied
                    // mutator sets, but this would be too slow, I think.
                    None
                };

                spend_info.insert(u64::try_from(mutxo_list_index).unwrap(), spent_in_block);
            }

            spend_info
        }

        let spend_info = spend_info(self).await;
        for (mutxo_list_index, spent_in_block) in spend_info {
            match spent_in_block {
                Some((block_hash, block_timestamp, block_height)) => {
                    self.wallet_state
                        .wallet_db
                        .mark_mutxo_as_spent_known_block(
                            mutxo_list_index,
                            block_hash,
                            block_timestamp,
                            block_height,
                        )
                        .await
                }
                None => {
                    self.wallet_state
                        .wallet_db
                        .mark_mutxo_as_spent_unknown_block(mutxo_list_index)
                        .await
                }
            }
        }

        Ok(())
    }

    /// Rescan the specified (inclusive) range of blocks for guesser rewards to
    /// this node's wallet.
    ///
    /// Must be followed up by a call to [`Self::rescan_outgoing`] to ensure
    /// wallet integrity. Otherwise a wrong balance might be reported by the
    /// wallet.
    ///
    /// # Panics
    /// - If start block height is greater than end block height
    pub(crate) async fn rescan_guesser_rewards(
        &mut self,
        first: BlockHeight,
        last: BlockHeight,
        known_guessers: &HashMap<GuesserReceiverData, Digest>,
    ) {
        let first: u64 = first.into();
        let last: u64 = last.into();
        assert!(
            first <= last,
            "Must call function with a non-empty range. Got range: {first}..={last}."
        );

        let num_mps_per_mutxo = self.cli().number_of_mps_per_utxo;

        let mut recovery_list = vec![];
        for block_height in first..=last {
            let Some(block_hash) = self
                .chain
                .archival_state()
                .archival_block_mmr
                .ammr()
                .try_get_leaf(block_height)
                .await
            else {
                warn!("Attempted to rescan block height {block_height} which is not known. Ending recan now.");
                return;
            };

            let block_header = self
                .chain
                .archival_state()
                .get_block_header(block_hash)
                .await
                .expect("Must have block header for canonical block");

            let Some(&receiver_preimage) = known_guessers.get(&block_header.guesser_receiver_data)
            else {
                trace!("block {block_height} not guessed by us.");
                continue;
            };

            // Check if the two guesser rewards have already been added to the
            // wallet.
            let guesser_rewards = self
                .chain
                .archival_state()
                .guesser_reward_addition_records_for_block(block_height)
                .await
                .expect("Must know block if block hash could be found");

            let mut all_present = true;
            for (addition_record, aocl_index) in &guesser_rewards {
                let guesser_reward = StrongUtxoKey::new(*addition_record, *aocl_index);
                if !self.wallet_state.wallet_db.has_mutxo(&guesser_reward).await {
                    all_present = false;
                    break;
                }
            }

            if all_present {
                debug!(
                    "Block {block_height} was guessed by us, but this was already registered by the wallet"
                );
                continue;
            }

            info!("Block {block_height} was guessed by us, and not registered by the wallet.");

            // Load entire block from disk since we need some data that we have
            // no other way to get.
            let block = self
                .chain
                .archival_state()
                .get_block(block_hash)
                .await
                .unwrap()
                .expect("Block in archival MMR must be present on disk");

            let sender_randomness = block_hash;
            for (guesser_utxo, (_addition_record, aocl_index)) in block
                .kernel
                .guesser_fee_utxos()
                .expect("Stored block must have guesser UTXOs")
                .into_iter()
                .zip_eq(guesser_rewards)
            {
                let mutxo = MonitoredUtxo::new(
                    guesser_utxo.clone(),
                    num_mps_per_mutxo,
                    aocl_index,
                    sender_randomness,
                    receiver_preimage,
                    &block,
                );
                self.wallet_state.wallet_db.insert_mutxo(mutxo).await;

                // UTXO was not seen by wallet-db before, so we assume
                // we don't have recovery data for it.
                let utxo_ms_recovery_data = IncomingUtxoRecoveryData {
                    utxo: guesser_utxo,
                    sender_randomness,
                    receiver_preimage,
                    aocl_index,
                };
                recovery_list.push(utxo_ms_recovery_data);
            }
        }

        // write UTXO-recovery data to disk.
        for recovery_data in recovery_list {
            self.wallet_state
                .store_utxo_ms_recovery_data(recovery_data)
                .await
                .expect("Failed to store mutator set recovery data to file.");
        }
    }

    /// Rescan the specified (inclusive) range of blocks for incoming UTXOs that
    /// were added as expected UTXOs to the wallet database.
    ///
    /// Must be followed up by a call to [`Self::rescan_outgoing`] to ensure
    /// wallet integrity. Otherwise a wrong balance might be reported by the
    /// wallet.
    ///
    /// Never loads the entire block from disk, so performance is good.
    ///
    /// # Panics
    /// - If start block height is greater than end block height
    pub async fn rescan_expected_incoming(&mut self, first: BlockHeight, last: BlockHeight) {
        let first: u64 = first.into();
        let last: u64 = last.into();
        assert!(
            first <= last,
            "Must call function with a non-empty range. Got range: {first}..={last}."
        );

        let num_mps_per_utxo = self.cli.number_of_mps_per_utxo;

        debug!("Rescanning range {first}..={last} for expected incoming.",);

        let mut recovery_list = vec![];
        for block_height in first..=last {
            let Some((addition_records, block_hash)) = self
                .chain
                .archival_state()
                .addition_record_indices_for_block_by_height(block_height)
                .await
            else {
                warn!("Attempted to rescan block height {block_height} which is not known. Ending recan now.");
                return;
            };

            let own_utxos = self
                .wallet_state
                .scan_for_expected_utxos(addition_records.keys())
                .await;

            if own_utxos.is_empty() {
                trace!("No expected UTXOs found in block of height {block_height}");
                continue;
            }

            debug!(
                "Found {} claimable UTXOs in block height {block_height}, from expected UTXOs.",
                own_utxos.len()
            );

            // Load block header to get relevant block meta-information
            let block_header = self
                .chain
                .archival_state()
                .get_block_header(block_hash)
                .await
                .expect("Must have block header for canonical block");

            // recovery list will only contain not-already processed UTXOs, so
            // there will be no duplication of records, either in the database
            // nor in the incoming_randomness recovery file from this method.
            let block_info = (block_hash, block_header.timestamp, block_header.height);

            for incoming_utxo in own_utxos {
                let addition_record = incoming_utxo.addition_record();
                let IncomingUtxo {
                    utxo,
                    sender_randomness,
                    receiver_preimage,
                    ..
                } = incoming_utxo.to_owned();
                let aocl_indices = addition_records
                    .get(&addition_record)
                    .expect("Block must have addition record for matching expected UTXO");

                // Loop to handle if same addition record is present in block
                // multiple times. Then we must claim all those addition
                // records.
                for &aocl_index in aocl_indices {
                    let mutxo = MonitoredUtxo::new_from_block_info(
                        utxo.clone(),
                        num_mps_per_utxo,
                        aocl_index,
                        sender_randomness,
                        receiver_preimage,
                        block_info,
                    );

                    let strong_key = mutxo.strong_utxo_key();

                    match self.wallet_state.wallet_db.insert_mutxo(mutxo).await {
                        MonitoredUtxoInsertResult::New(_) => {
                            // UTXO was not seen by wallet-db before.
                            let utxo_ms_recovery_data = IncomingUtxoRecoveryData {
                                utxo: utxo.clone(),
                                sender_randomness,
                                receiver_preimage,
                                aocl_index,
                            };
                            recovery_list.push(utxo_ms_recovery_data);
                        }
                        MonitoredUtxoInsertResult::Existing(_) => {
                            // This UTXO was already seen by wallet-db. This is either a reorganization,
                            // or the reapplication of an already-processed block. Either way, update
                            // the block hash in which the UTXO was received.
                            self.wallet_state
                                .wallet_db
                                .update_mutxo_confirmation_block(&strong_key, block_info)
                                .await;
                        }
                    }
                }
            }
        }

        // write UTXO-recovery data to disk.
        for recovery_data in recovery_list {
            self.wallet_state
                .store_utxo_ms_recovery_data(recovery_data)
                .await
                .expect("Failed to store mutator set recovery data to file.");
        }
    }

    /// Rescan a specific block for incoming UTXOs that were announced on-chain,
    /// for the specified list of spending keys. Fast if node maintains a UTXO
    /// index. Otherwise, potentially slow.
    ///
    /// # Panics
    ///
    ///  - If database is corrupted.
    async fn rescan_single_block_announced_incoming(
        &mut self,
        keys: &HashMap<AnnouncementFlag, SpendingKey>,
        block_height: u64,
    ) -> Result<()> {
        let Some(block_hash) = self
            .chain
            .archival_state()
            .archival_block_mmr
            .ammr()
            .try_get_leaf(block_height)
            .await
        else {
            warn!("Attempted to rescan block height {block_height} which is not known. Ending recan now.");
            return Ok(());
        };

        // If there is a UTXO index and if does not know about any notifications
        // for us in this block return early. But it takes a little digging to
        // get this information.
        let maybe_utxo_index_with_flags =
            if let Some(utxo_index) = self.chain.archival_state().utxo_index.as_ref() {
                Some(utxo_index.announcement_flags(block_hash).await)
            } else {
                None
            };

        let mut matched_announcement_flags_from_utxo_index = HashSet::new();
        match maybe_utxo_index_with_flags {
            // UTXO index does not know about this block.
            Some(None) => {
                error!("Known block not processed by UTXO index.");
                return Ok(());
            }

            // UTXO index knows the block and which announcements it contains.
            // Potential opportunity for early abort.
            Some(Some(announcement_flags)) => {
                matched_announcement_flags_from_utxo_index = announcement_flags
                    .into_iter()
                    .filter(|ann| keys.contains_key(ann))
                    .collect::<HashSet<_>>();
                if matched_announcement_flags_from_utxo_index.is_empty() {
                    debug!("Found no announced UTXOs for us in block {block_hash:x}");
                    return Ok(());
                }
            }

            // There is no UTXO index.
            None => (),
        }

        let block = self
            .chain
            .archival_state()
            .get_block(block_hash)
            .await
            .unwrap()
            .expect("Block in archival MMR must be present on disk");

        let can_use_utxo_index_speedup = !matched_announcement_flags_from_utxo_index.is_empty();
        let keys: HashSet<_> = if can_use_utxo_index_speedup {
            matched_announcement_flags_from_utxo_index
                .into_iter()
                .map(|flag| &keys[&flag])
                .collect()
        } else {
            keys.values().collect()
        };
        self.wallet_state
            .rescan_block_for_announced_incoming(&block, keys)
            .await
            .unwrap();

        Ok(())
    }

    /// Rescan the specified (inclusive) range of canonical blocks for incoming
    /// UTXOs that were announced on-chain, for the specified list of spending
    /// keys.
    ///
    /// Must be followed up by a call to [`Self::rescan_outgoing`] to ensure
    /// wallet integrity. Otherwise a wrong balance might be reported by the
    /// wallet.
    ///
    /// Fast if node maintains a UTXO index, otherwise potentially slow.
    ///
    /// # Panics
    /// - If start block height is greater than end block height
    pub async fn rescan_announced_incoming(
        &mut self,
        keys: Vec<SpendingKey>,
        first: BlockHeight,
        last: BlockHeight,
    ) -> Result<()> {
        let first: u64 = first.into();
        let last: u64 = last.into();
        assert!(
            first <= last,
            "Must call function with a non-empty range. Got range: {first}..={last}."
        );

        let keys: HashMap<AnnouncementFlag, SpendingKey> = keys
            .into_iter()
            .map(|key| ((&key.to_address()).into(), key))
            .collect();
        debug!(
            "Rescanning {} keys in range {first}..={last} for announced incoming.",
            keys.len()
        );

        // Notice that we *do not* use the announcement flag to block height
        // lookup here in case the node maintains a UTXO index but instead loop
        // over all blocks in the range. This is done because the announcement
        // flag to block height lookup may be pruned in size for addresses
        // receiving very many UTXOs.
        for block_height in first..=last {
            self.rescan_single_block_announced_incoming(&keys, block_height)
                .await?;
        }

        Ok(())
    }

    /// Determine whether the conditions are met to enter into sync mode.
    ///
    /// Specifically, compute a boolean value based on
    ///  - whether the foreign cumulative proof-of-work exceeds that of our own;
    ///  - whether the foreign block has a bigger block height and the height
    ///    difference exceeds the threshold set by the CLI.
    ///
    /// The main loop relies on this criterion to decide whether to enter sync
    /// mode. If the main loop activates sync mode, it affects the entire
    /// application.
    pub(crate) fn sync_mode_threshold_stateless(
        own_block_tip_header: &BlockHeader,
        claimed_height: BlockHeight,
        claimed_cumulative_pow: ProofOfWork,
        sync_mode_threshold: usize,
    ) -> bool {
        own_block_tip_header.cumulative_proof_of_work < claimed_cumulative_pow
            && claimed_height - own_block_tip_header.height > sync_mode_threshold as i128
    }

    /// Determine whether the conditions are met to enter into sync mode.
    ///
    /// Specifically, compute a boolean value based on
    ///  - whether the foreign cumulative proof-of-work exceeds that of our own;
    ///  - whether the foreign block has a bigger block height and the height
    ///    difference exceeds the threshold set by the CLI.
    ///
    /// The main loop relies on this criterion to decide whether to enter sync
    /// mode. If the main loop activates sync mode, it affects the entire
    /// application.
    pub(crate) fn sync_mode_criterion(
        &self,
        claimed_max_height: BlockHeight,
        claimed_cumulative_pow: ProofOfWork,
    ) -> bool {
        let own_block_tip_header = self.chain.tip().header();
        Self::sync_mode_threshold_stateless(
            own_block_tip_header,
            claimed_max_height,
            claimed_cumulative_pow,
            self.cli().sync_mode_threshold,
        )
    }

    /// Whether this is a light node that must download blocks from a peer with
    /// this tip to catch up with it, and is not doing so already.
    ///
    /// False while the node searches for a block to start from.
    pub(crate) fn should_catch_up_with(
        &self,
        height: BlockHeight,
        cumulative_pow: ProofOfWork,
        now: Timestamp,
    ) -> bool {
        self.cli.node_type == NodeType::Light
            && self.net.tip_search.is_none()
            && !self.is_catching_up(now)
            && self.sync_mode_criterion(height, cumulative_pow)
    }

    /// Whether a light node is downloading blocks from a peer to catch up with
    /// it. False if the peer has taken too long.
    pub(crate) fn is_catching_up(&self, now: Timestamp) -> bool {
        self.net
            .light_state_catch_up
            .as_ref()
            .is_some_and(|catch_up| !catch_up.is_stalled(now))
    }

    /// Return the address where all guesser rewards and transaction proof
    /// upgrading rewards should be sent.
    ///
    /// Also returns the address' privacy preimage, if known.
    pub fn mining_rewards_address(&self) -> (ReceivingAddress, Option<Digest>) {
        match self.cli().mining_address() {
            Some(addr) => (addr, None),
            None => {
                let key = self.wallet_state.wallet_entropy.guesser_fee_key();

                (key.to_address().into(), Some(key.receiver_preimage()))
            }
        }
    }

    /// The composer's witness for a block on this predecessor, from the
    /// archival state while it is synced to it. None where the rules need no
    /// witness.
    pub(crate) async fn composer_witness(
        &self,
        predecessor: &Block,
    ) -> Result<Option<ComposerWitness>> {
        let network = self.cli().network;
        let next_height = predecessor.header().height.next();
        let consensus_rules = ConsensusRuleSet::infer_from(network, next_height);
        if !consensus_rules.requires_predecessor_claim() {
            return Ok(None);
        }

        if self.chain.tip().hash() != predecessor.hash() {
            bail!("tip changed while composing");
        }
        let knows_ams = self
            .chain
            .archival_state()
            .knows_mutator_set_witness(predecessor)
            .await;
        let prev_block_transaction_mutator_set = self
            .chain
            .mutator_set_after_by_block_hash(predecessor.header().prev_block_digest)
            .await
            .unwrap_or_default();

        Ok(Some(ComposerWitness {
            knows_ams,
            prev_block_transaction_mutator_set,
            previous: None,
        }))
    }

    /// Automatically assemble the composer parameters for composing the next
    /// block from the state.
    ///
    /// The next block height is passed as an argument as opposed to being read
    /// from state since the caller needs to declare it to resolve race
    /// conditions.
    ///
    /// # Panics
    ///
    ///  - If `next_block_height` is genesis.
    pub(crate) fn composer_parameters(&self, next_block_height: BlockHeight) -> ComposerParameters {
        assert!(!next_block_height.is_genesis());

        // Is coinbase distribution overridden through flags or CLI commands?
        // - First look at overridde through mining state
        // - then look at override through CLI flag.
        let overridden_coinbase_distribution =
            match self.mining_state.overridden_coinbase_distribution() {
                Some(distr) => Some(distr),
                None => self.cli().mining_address().map(CoinbaseDistribution::solo),
            };

        self.wallet_state.composer_parameters(
            next_block_height,
            self.cli.guesser_fraction,
            self.cli.fee_notification,
            overridden_coinbase_distribution,
        )
    }

    /// Returns true iff the incoming block proposal is more favorable than the
    /// one we're currently working on. Returns false if peer is either not
    /// whitelisted, or if all foreign block proposals should be rejected.
    ///
    /// Favor [`Self::favor_incoming_block_proposal`] whenever the digests are
    /// available, as this function can return false positives in case of a
    /// reorganization.
    pub(crate) fn favor_incoming_block_proposal_legacy(
        &self,
        incoming_block_height: BlockHeight,
        incoming_guesser_fee: NativeCurrencyAmount,
    ) -> Result<(), BlockProposalRejectError> {
        let expected_height = self.chain.tip().header().height.next();
        if incoming_block_height != expected_height {
            return Err(BlockProposalRejectError::WrongHeight {
                received: incoming_block_height,
                expected: expected_height,
            });
        }

        if self.mining_state.block_proposal.has_own() {
            return Err(BlockProposalRejectError::HasOwnBlockProposal);
        }

        let maybe_existing_fee = self.mining_state.block_proposal.map(|x| {
            x.body()
                .total_guesser_reward()
                .expect("block in state must be valid")
        });
        if maybe_existing_fee.is_some_and(|current| current >= incoming_guesser_fee)
            || incoming_guesser_fee.is_zero()
        {
            Err(BlockProposalRejectError::InsufficientFee {
                current: maybe_existing_fee,
                received: incoming_guesser_fee,
            })
        } else {
            Ok(())
        }
    }

    /// Returns true iff the incoming block proposal is more favorable than the
    /// one we're currently working on. Returns false if block proposal does not
    /// have expected parent.
    pub(crate) fn favor_incoming_block_proposal(
        &self,
        incoming_proposal_prev_block_digest: Digest,
        incoming_guesser_fee: NativeCurrencyAmount,
    ) -> Result<(), BlockProposalRejectError> {
        let current_tip_digest = self.chain.tip().hash();
        if incoming_proposal_prev_block_digest != current_tip_digest {
            return Err(BlockProposalRejectError::WrongParent {
                received: incoming_proposal_prev_block_digest,
                expected: current_tip_digest,
            });
        }

        if self.mining_state.block_proposal.has_own() {
            return Err(BlockProposalRejectError::HasOwnBlockProposal);
        }

        let maybe_existing_fee = self.mining_state.block_proposal.map(|x| {
            x.body()
                .total_guesser_reward()
                .expect("block in state must be valid")
        });
        if maybe_existing_fee.is_some_and(|current| current >= incoming_guesser_fee)
            || incoming_guesser_fee.is_zero()
        {
            Err(BlockProposalRejectError::InsufficientFee {
                current: maybe_existing_fee,
                received: incoming_guesser_fee,
            })
        } else {
            Ok(())
        }
    }

    /// Returns true iff the block proposal pays more guesser reward than the
    /// one being guessed on, if any.
    ///
    /// Caller must have validated the new block proposal before calling this
    /// function.
    ///
    /// # Panics
    ///
    /// - If the new block proposal has a negative fee.
    pub(crate) fn block_proposal_warrants_guess_restart(&self, new_proposal: &Block) -> bool {
        match self.mining_state.mining_status {
            MiningStatus::Guessing(guessing_work_info) => {
                let new_guesser_reward = new_proposal
                    .body()
                    .total_guesser_reward()
                    .expect("New proposal must be valid");
                new_guesser_reward > guessing_work_info.total_guesser_fee
            }

            // If currently composing, don't interrupt this process
            MiningStatus::Composing(_) => false,

            // If no proposal is being worked on, get started on one.
            MiningStatus::Inactive => true,
        }
    }

    /// Returns true iff the current block proposal is present, has a high
    /// enough guesser fee to be worth guessing on, and its transaction has not
    /// retired. The fee always suffices if proposal was made locally.
    pub(crate) fn current_block_proposal_meets_threshold(&self) -> bool {
        let block = match &self.mining_state.block_proposal {
            BlockProposal::OwnComposition((block, _)) => block,
            BlockProposal::ForeignComposition(block)
                if block
                    .relative_guesser_reward()
                    .is_ok_and(|x| x >= self.cli.minimum_guesser_fraction) =>
            {
                block
            }
            BlockProposal::ForeignComposition(_) | BlockProposal::None => return false,
        };

        // Avoid working on blocks with retired transactions.
        !block
            .body()
            .transaction_kernel
            .retires_before(Timestamp::now())
    }

    /// Determine whether the incoming block is more canonical than the current
    /// tip, *i.e.*, wins the fork choice rule.
    ///
    /// If the incoming block equals the current tip, this function returns
    /// false.
    pub fn incoming_block_is_more_canonical(&self, incoming_block: &Block) -> bool {
        let winner = Block::fork_choice_rule(self.chain.tip(), incoming_block);
        winner.hash() != self.chain.tip().hash()
    }

    /// Whether the block is already stored or, on a light node, whether it is
    /// one of the recent tips.
    pub(crate) async fn is_known_block(&self, block_hash: Digest) -> bool {
        match self.cli.node_type {
            NodeType::Archival => {
                self.chain
                    .archival_state()
                    .block_is_stored(block_hash)
                    .await
            }
            NodeType::Light => self.chain.recent_mutator_sets().contains_block(block_hash),
        }
    }

    /// Whether a light node can make the block its tip, which takes that its
    /// parent is one of the recent tips. Always true for archival nodes.
    pub(crate) fn can_connect(&self, block: &Block) -> bool {
        let parent = block.header().prev_block_digest;
        self.cli.node_type == NodeType::Archival
            || self.chain.recent_mutator_sets().contains_block(parent)
    }

    /// Retrieve block height of last change to wallet balance.
    ///
    /// note: this fn could be implemented as:
    ///   1. get_balance_history()
    ///   2. sort by height
    ///   3. return height of last entry.
    ///
    /// this implementation is a bit more efficient as it avoids
    ///   the sort and some minor work looking up amount and confirmation
    ///   height of each utxo.
    ///
    /// Presently this is o(n) with the number of monitored utxos.
    /// if storage could keep track of latest spend utxo for the active
    /// tip, then this could be o(1).
    async fn get_latest_balance_height_internal(&self) -> Option<BlockHeight> {
        let monitored_utxos = self.wallet_state.wallet_db.monitored_utxos();

        if monitored_utxos.is_empty().await {
            return None;
        }

        let mut max_spent_in_block: Option<BlockHeight> = None;
        let mut max_confirmed_in_block: Option<BlockHeight> = None;

        // monitored_utxos are ordered by confirmed_in_block ascending.
        // To efficiently find max(confirmed_in_block) we can start at the end
        // and work backward until we find the first utxo with a valid
        // membership proof for current tip.
        //
        // We then continue working backward through all entries to
        // determine max(spent_in_block)

        // note: Stream trait does not have a way to reverse, so instead
        // of stream_values() we use stream_many_values() and supply
        // an iterator of indexes that are already reversed.

        let stream = monitored_utxos.stream_many_values((0..monitored_utxos.len().await).rev());
        pin_mut!(stream); // needed for iteration

        let is_archival = self.chain.is_archival_node();

        while let Some(mutxo) = stream.next().await {
            if is_archival {
                // if archival, don't assume presence of membership proofs.
                let (hash, _, height) = mutxo.confirmed_in_block;
                if max_confirmed_in_block.is_none_or(|x| x < height)
                    && self
                        .chain
                        .archival_state()
                        .is_canonical_block(hash, height)
                        .await
                {
                    max_confirmed_in_block = Some(height);
                }

                // Only spends with known blocks are counted.
                if let MonitoredUtxoSpentStatus::SpentIn {
                    block_height,
                    block_hash,
                    ..
                } = mutxo.spent
                {
                    if max_spent_in_block.is_none_or(|x| x < block_height)
                        && self
                            .chain
                            .archival_state()
                            .is_canonical_block(block_hash, block_height)
                            .await
                    {
                        max_spent_in_block = Some(block_height);
                    }
                }
            } else {
                let current_tip_digest = self.chain.tip().hash();
                if max_confirmed_in_block.is_none()
                    && mutxo
                        .get_membership_proof_for_block(current_tip_digest)
                        .is_some()
                {
                    let (.., confirmed_in_block) = mutxo.confirmed_in_block;
                    max_confirmed_in_block = Some(confirmed_in_block);
                }

                // Only spends with known blocks are counted.
                if let MonitoredUtxoSpentStatus::SpentIn { block_height, .. } = mutxo.spent {
                    if mutxo
                        .get_membership_proof_for_block(current_tip_digest)
                        .is_some()
                        && max_spent_in_block.is_none_or(|x| x < block_height)
                    {
                        max_spent_in_block = Some(block_height);
                    }
                }
            }
        }

        max(max_confirmed_in_block, max_spent_in_block)
    }

    /// Retrieve wallet balance history
    pub async fn get_balance_history(
        &self,
    ) -> Vec<(Digest, Timestamp, BlockHeight, NativeCurrencyAmount)> {
        let validator = self.utxo_validator();

        let mut history = vec![];

        let monitored_utxos = self.wallet_state.wallet_db.monitored_utxos();
        let stream = monitored_utxos.stream_values().await;
        pin_mut!(stream); // needed for iteration
        while let Some(monitored_utxo) = stream.next().await {
            let amount = monitored_utxo.utxo.get_native_currency_amount();
            let (confirming_block, confirmation_timestamp, confirmation_height) =
                monitored_utxo.confirmed_in_block;

            let state = validator.mutxo_state(&monitored_utxo).await;
            if matches!(state, MonitoredUtxoState::Unsynced) {
                continue;
            }
            let received = (
                confirming_block,
                confirmation_timestamp,
                confirmation_height,
                amount,
            );
            history.push(received);

            if matches!(state, MonitoredUtxoState::Spent(_)) {
                let spend = match monitored_utxo.spent {
                    MonitoredUtxoSpentStatus::SpentIn {
                        block_hash,
                        block_height,
                        block_timestamp,
                    } => (block_hash, block_timestamp, block_height, -amount),
                    MonitoredUtxoSpentStatus::SpentInUnknownBlock => {
                        // If UTXO was spent but we don't know when, then record
                        // it as spent when it was received.
                        (
                            confirming_block,
                            confirmation_timestamp,
                            confirmation_height,
                            -amount,
                        )
                    }
                    MonitoredUtxoSpentStatus::Unspent => continue,
                };

                history.push(spend);
            }
        }

        history
    }

    /// Takes a list of [`InputCandidate`]s and adds unlocking information, such as
    ///  - lock script and witnesses;
    ///  - type script(s) and witnesses;
    ///  - mutator set membership proof.
    ///
    /// All inputs must be guaranteed to be spendable (and the unlocking
    /// information must be guaranteed to exist). Otherwise this function will
    /// crash.
    pub(crate) async fn unlock_inputs(&self, inputs: Vec<InputCandidate>) -> TxInputs {
        // Build a hashset of all tx inputs presently in the mempool.
        let index_sets_of_inputs_in_mempool_txs: HashSet<AbsoluteIndexSet> = self
            .wallet_state
            .mempool_outgoing_utxos
            .values()
            .flat_map(|tx_inputs| tx_inputs.keys())
            .copied()
            .collect();

        let lock_script_hash_to_spending_key: HashMap<Digest, SpendingKey> = self
            .wallet_state
            .get_all_known_spending_keys()
            .map(|x| (x.lock_script_hash(), x))
            .collect();

        // Double-check spendability of inputs.
        for synced_utxo in &inputs {
            // Double-check for expenditures by txs in mempool.
            let item = Tip5::hash(&synced_utxo.utxo);
            let absolute_index_set = AbsoluteIndexSet::compute(
                item,
                synced_utxo.sender_randomness,
                synced_utxo.receiver_preimage,
                synced_utxo.aocl_leaf_index,
            );
            assert!(
                !index_sets_of_inputs_in_mempool_txs.contains(&absolute_index_set),
                "Input UTXO may not be spent by a mempool transaction."
            );

            // Double-check for missing spending keys.
            let Some(_spending_key) =
                lock_script_hash_to_spending_key.get(&synced_utxo.utxo.lock_script_hash())
            else {
                panic!(
                    "Cannot find spending key for UTXO. You might have to bump your wallet\
                 derivation index. {:?}",
                    synced_utxo.utxo
                );
            };
        }

        // Adjoin unlocking information.
        let mut unlocked_utxos = vec![];
        let has_ams = self.is_true_archival();
        for synced_utxo in inputs {
            // Get mutator set membership proof ...
            let membership_proof = if has_ams {
                // ... from archival mutator set.
                let item = Tip5::hash(&synced_utxo.utxo);
                self.chain
                    .archival_state()
                    .archival_mutator_set
                    .ams()
                    .restore_membership_proof(
                        item,
                        synced_utxo.sender_randomness,
                        synced_utxo.receiver_preimage,
                        synced_utxo.aocl_leaf_index,
                    )
                    .await
                    .expect("Spendable monitored UTXOs must have valid membership proofs")
            } else {
                // ... from wallet database.
                let tip_digest = self.chain.tip_hash();
                let strong_key = synced_utxo.strong_utxo_key();
                let mutxo = self
                    .wallet_state
                    .wallet_db
                    .monitored_utxo_by_strong_key(&strong_key)
                    .await
                    .expect("Wallet status better reflect elements in the wallet database");
                mutxo.get_membership_proof_for_block(tip_digest).expect(
                    "If light node reports UTXO as synced, it better know the membership proof",
                )
            };

            let spending_key = lock_script_hash_to_spending_key
                .get(&synced_utxo.utxo.lock_script_hash())
                .expect("Already double-checked for existence of spending key.");

            // Create the transaction input object
            let unlocked_utxo = UnlockedUtxo::unlock(
                synced_utxo.utxo.clone(),
                spending_key.lock_script_and_witness(),
                membership_proof,
            );
            unlocked_utxos.push(unlocked_utxo);
        }

        unlocked_utxos.into()
    }

    /// Produce a list of *all* [`UnlockedUtxo`]s spendable at the given time.
    ///
    /// This is a convenience function applying common-case sane default
    /// strategies. While it is concretely inefficient, for small casual users
    /// that inefficiency is barely noticeable. In particular, this function
    /// does not apply a UTXO selection policy. For more fine-grained control
    /// and performance, go via the transaction creation API -- more
    /// specifically, the
    /// [`InputSelector`](crate::api::tx_initiation::builder::input_selector::InputSelector)
    /// .
    ///
    /// See also `Self::wallet_spendable_inputs` which is hidden behind the test
    /// flag.
    ///
    // Marked public for benchmarking; not part of the public API.
    #[doc(hidden)]
    pub async fn wallet_spendable_inputs_at_time(&self, timestamp: Timestamp) -> TxInputs {
        let tip_height = self.chain.tip_height();
        let wallet_status = self.get_wallet_status_for_tip().await;
        let inputs = wallet_status.spendable_inputs(timestamp);
        // omit policy
        let selected_inputs = inputs
            .into_iter()
            .map(|synced_utxo| InputCandidate::from_synced_utxo(synced_utxo, tip_height))
            .collect_vec();
        self.unlock_inputs(selected_inputs).await
    }

    pub(crate) fn get_own_handshakedata(&self) -> HandshakeData {
        let listen_port = self.cli().own_listen_port();
        let relay_transactions = !self.cli().blocks_only;
        let serve_ams = self.chain.is_archival_node() && !self.cli().no_serve_archival_mutator_set;
        HandshakeData {
            tip_header: *self.chain.tip().header(),
            listen_port,
            network: self.cli().network,
            instance_id: self.net.instance_id,
            version: VersionString::new_from_str(
                self.cli().advertised_version.as_deref().unwrap_or(VERSION),
            ),
            // For now, all nodes are archival nodes
            is_archival_node: self.chain.is_archival_node(),
            is_bootstrapper_node: false,
            timestamp: SystemTime::now(),
            extra_data: HandshakeData::extra_data(
                relay_transactions,
                serve_ams.then(|| self.cli().archival_mutator_set_work()),
            ),
        }
    }

    /// Return all coins owned by the wallet. Only returns synced and unspent
    /// UTXOs.
    pub async fn coins_with_possible_timelocks(&self) -> Vec<CoinWithPossibleTimeLock> {
        let tip_height = self.chain.tip_height();
        let monitored_utxos = self.wallet_state.wallet_db.monitored_utxos();
        let mut own_coins = vec![];

        let validator = self.utxo_validator();
        let stream = monitored_utxos.stream_values().await;
        pin_mut!(stream); // needed for iteration
        while let Some(mutxo) = stream.next().await {
            let status = validator.mutxo_state(&mutxo).await;

            if !matches!(status, MonitoredUtxoState::SyncedAndUnspent) {
                continue;
            };

            let num_confirmations = tip_height
                .checked_sub(mutxo.confirmed_in_block.2.value())
                .map(|x| x.value() + 1);

            own_coins.push(CoinWithPossibleTimeLock {
                amount: mutxo.utxo.get_native_currency_amount(),
                confirmed: mutxo.confirmed_in_block.1,
                release_date: mutxo.utxo.release_date(),
                aocl_leaf_index: mutxo.aocl_leaf_index,
                lock_script_hash: mutxo.utxo.lock_script_hash(),
                num_confirmations,
            });
        }
        own_coins
    }

    /// Check if a UTXO can be registered to the wallet. The UTXO is expected to
    /// not be associated with an on-chain announcement, as this method requires
    /// an encrypted UTXO notification, which will usually be received
    /// off-chain.
    ///
    /// `max_search_depth` denotes how many blocks back from tip we attempt
    /// to find the transaction in a block. `None` means unlimited.
    ///
    /// `encrypted_utxo_notification` is expected to hold encrypted data about
    /// a future or past UTXO, which can be claimed by this client.
    ///
    /// # Returns
    /// - Ok(None) if this UTXO is already registered by the wallet.
    /// - Ok(Some(claim)) if this UTXO is new to the wallet.
    /// - Err if this UTXO cannot be claimed by this wallet.
    pub(crate) async fn claim_utxo(
        &self,
        encrypted_utxo_notification: String,
        max_search_depth: Option<u64>,
    ) -> Result<Option<ClaimUtxoData>, ClaimError> {
        let network = self.cli().network;

        let utxo_transfer_encrypted =
            EncryptedUtxoNotification::from_bech32m(&encrypted_utxo_notification, network)?;

        let spending_key = self
            .wallet_state
            .find_known_spending_key_for_receiver_identifier(
                utxo_transfer_encrypted.receiver_identifier,
            )
            .ok_or(ClaimError::UtxoUnknown)?;

        let utxo_notification = utxo_transfer_encrypted.decrypt_with_spending_key(&spending_key)?;

        debug!("claim-utxo: decrypted {:#?}", utxo_notification);

        // Has wallet already registered this UTXO?
        if self
            .wallet_state
            .find_monitored_utxo(&utxo_notification.utxo, utxo_notification.sender_randomness)
            .await
            .is_some()
        {
            info!("found monitored utxo. Returning early.");
            return Ok(None);
        }

        let incoming_utxo = IncomingUtxo::from_utxo_notification_payload(
            utxo_notification,
            spending_key.privacy_preimage(),
        );

        if !incoming_utxo.utxo.all_type_script_states_are_valid() {
            let err = ClaimError::InvalidTypeScript;
            warn!("{}", err.to_string());
            return Err(err);
        }

        if incoming_utxo.utxo.lock_script_hash() != spending_key.lock_script_hash() {
            let err = ClaimError::ForeignLockScript;
            warn!("{}", err.to_string());
            return Err(err);
        }

        // check if wallet is already expecting this utxo.
        let addition_record = incoming_utxo.addition_record();
        let has_expected_utxo = self.wallet_state.has_expected_utxo(addition_record).await;

        // Check if UTXO has already been mined in a transaction.
        let mined_in_block = self
            .chain
            .archival_state()
            .find_canonical_block_with_output(addition_record, max_search_depth)
            .await;
        let maybe_prepared_mutxo = match mined_in_block {
            Some(block) => {
                let aocl_leaf_index = {
                    // Find matching AOCL leaf index that must be in this block
                    let last_aocl_index_in_block = block
                        .mutator_set_accumulator_after()
                        .expect("Block from state must have mutator set after")
                        .aocl
                        .num_leafs()
                        - 1;
                    let num_outputs_in_block: u64 = block
                        .all_addition_records()
                        .expect("Block from state must have addition records")
                        .len()
                        .try_into()
                        .unwrap();
                    let min_aocl_leaf_index = last_aocl_index_in_block - num_outputs_in_block + 1;
                    let mut haystack = last_aocl_index_in_block;
                    let ams = self.chain.archival_state().archival_mutator_set.ams();
                    while ams.aocl.get_leaf_async(haystack).await
                        != addition_record.canonical_commitment
                    {
                        assert!(haystack > min_aocl_leaf_index);
                        haystack -= 1;
                    }

                    haystack
                };

                let mut monitored_utxo = MonitoredUtxo::new(
                    incoming_utxo.utxo.clone(),
                    self.cli().number_of_mps_per_utxo,
                    aocl_leaf_index,
                    incoming_utxo.sender_randomness,
                    incoming_utxo.receiver_preimage,
                    &block,
                );

                let item = Tip5::hash(&incoming_utxo.utxo);
                let ams = self.chain.archival_state().archival_mutator_set.ams();
                let msmp = ams
                    .restore_membership_proof(
                        item,
                        incoming_utxo.sender_randomness,
                        incoming_utxo.receiver_preimage,
                        aocl_leaf_index,
                    )
                    .await
                    .map_err(|x| anyhow::anyhow!("Could not restore mutator set membership proof. Is archival mutator set corrupted? Got error: {x}"))?;

                let tip_digest = self.chain.tip_hash();

                if !self.is_true_archival() {
                    monitored_utxo.add_membership_proof_for_tip(tip_digest, msmp.clone());
                }

                // Was UTXO already spent? If so, register it as such.
                let msa = ams.accumulator().await;
                if !msa.verify(item, &msmp) {
                    warn!("Claimed UTXO was already spent. Marking it as such.");

                    if let Some(spending_block) = self
                        .chain
                        .archival_state()
                        .find_canonical_block_with_input(
                            msmp.compute_indices(item),
                            max_search_depth,
                        )
                        .await
                    {
                        let block_hash = spending_block.hash();
                        let block_height = spending_block.header().height;
                        warn!(
                            "Claimed UTXO was spent in block {block_hash:x}; which has height {block_height}",
                        );
                        monitored_utxo.mark_as_spent(Some((
                            spending_block.hash(),
                            spending_block.header().timestamp,
                            spending_block.header().height,
                        )));
                    } else {
                        error!(
                            "Claimed UTXO's mutator set membership proof was invalid but we could \
                         not find the block in which it was spent. Was it spent a long time ago?"
                        );
                        monitored_utxo.mark_as_spent(None);
                    }
                }

                Some(monitored_utxo)
            }
            None => None,
        };

        let expected_utxo = incoming_utxo.into_expected_utxo(UtxoNotifier::Cli);
        Ok(Some(ClaimUtxoData {
            prepared_monitored_utxo: maybe_prepared_mutxo,
            has_expected_utxo,
            expected_utxo,
        }))
    }

    /// In case the wallet database is corrupted or deleted, this method will restore
    /// monitored UTXO data structures from recovery data. This method should only be
    /// called on startup, not while the program is running, since it will only restore
    /// a wallet state, if the monitored UTXOs have been deleted. Not merely if they
    /// are not synced with a valid mutator set membership proof. And this corruption
    /// can only happen if the wallet database is deleted or corrupted.
    ///
    /// # Panics
    ///
    /// Panics if the mutator set is not synced to current tip.
    pub(crate) async fn restore_monitored_utxos_from_recovery_data(&mut self) -> Result<()> {
        let tip_hash = self.chain.tip_hash();
        let ams_ref = &self.chain.archival_state().archival_mutator_set;

        let asm_sync_label = ams_ref.get_sync_label();
        assert_eq!(
            tip_hash, asm_sync_label,
            "Error: sync label in archival mutator set database disagrees with \
            block tip. Archival mutator set must be synced to tip for successful \
            MUTXO recovery.\n\
            Possible causes: different or new genesis block; corrupt file system.\n\
            Possible solution: try deleting the database at `DATA_DIR/databases/`. \
            Get the value of `DATA_DIR` from the first message in the log, and \
            *do not* delete the wallet file or directory.\n\n\
            Tip:\n{tip_hash:x};\nsync label:\n{asm_sync_label:x}"
        );

        // Fetch all incoming UTXOs from recovery data. Then make a HashMap for
        // fast lookup.
        let incoming_utxos = self.wallet_state.read_utxo_ms_recovery_data().await?;
        let incoming_utxo_count = incoming_utxos.len();
        info!("Checking {} incoming UTXOs", incoming_utxo_count);

        let known_keys: HashSet<_> = self
            .wallet_state
            .get_all_known_spending_keys()
            .map(|x| x.lock_script_hash())
            .collect();

        let is_true_archival = self.is_true_archival();
        let mut recovery_data_for_missing_mutxos = vec![];
        {
            // Two UTXOs are considered the same iff their AOCL index and
            // their addition record agree. Otherwise, they are different.
            let mutxos: HashMap<StrongUtxoKey, MonitoredUtxo> = self
                .wallet_state
                .wallet_db
                .monitored_utxos()
                .stream_values()
                .await
                .map(|x| {
                    (
                        StrongUtxoKey::new(x.addition_record(), x.aocl_leaf_index),
                        x,
                    )
                })
                .collect()
                .await;
            let mut seen_recovery_entries = HashSet::<Digest>::default();

            for incoming_utxo in incoming_utxos {
                let new_value = seen_recovery_entries.insert(Tip5::hash(&incoming_utxo));
                if !new_value {
                    warn!(
                        "Recovery data contains duplicated entries. Entry with AOCL index {} \
                     was duplicated.",
                        incoming_utxo.aocl_index
                    );
                    continue;
                }

                let has_key = known_keys.contains(&incoming_utxo.utxo.lock_script_hash());
                if !has_key {
                    error!(
                        "Your {WALLET_INCOMING_SECRETS_FILE_NAME} contains UTXOs for which your\
                     wallet does not have a spending key. Are you using a seed incompatible with\
                     this file, or do you need to bump your wallet's derivation index?"
                    );
                    continue;
                }

                let strong_key =
                    StrongUtxoKey::new(incoming_utxo.addition_record(), incoming_utxo.aocl_index);
                let wallet_mutxo = mutxos.get(&strong_key);
                let should_be_recovered = match wallet_mutxo {
                    Some(mutxo) => {
                        !is_true_archival && mutxo.get_latest_membership_proof_entry().is_some()
                    }
                    None => true,
                };

                if should_be_recovered {
                    recovery_data_for_missing_mutxos.push(incoming_utxo);
                }
            }
        }

        if recovery_data_for_missing_mutxos.is_empty() {
            info!(
                "No missing monitored UTXOs found in wallet database. Wallet database looks good."
            );
            return Ok(());
        }

        // For all recovery data where we did not find a matching monitored UTXO,
        // recover the MS membership proof, and insert a new monitored UTXO into the
        // wallet database.
        info!(
            "Attempting to restore {} missing monitored UTXOs to wallet database",
            recovery_data_for_missing_mutxos.len()
        );
        let current_aocl_leaf_count = ams_ref.ams().aocl.num_leafs().await;
        let mut restored_mutxos = 0;
        for incoming_utxo in recovery_data_for_missing_mutxos {
            // If the referenced UTXO is in the future from our tip, do not attempt to recover it. Instead: warn the user of this.
            if current_aocl_leaf_count <= incoming_utxo.aocl_index {
                warn!("Cannot restore UTXO with AOCL index {} because it is in the future from our tip. Current AOCL leaf count is {current_aocl_leaf_count}. Maybe this UTXO can be recovered once more blocks are downloaded from peers?", incoming_utxo.aocl_index);
                continue;
            }

            let ms_item = Tip5::hash(&incoming_utxo.utxo);
            let restored_msmp_res = ams_ref
                .ams()
                .restore_membership_proof(
                    ms_item,
                    incoming_utxo.sender_randomness,
                    incoming_utxo.receiver_preimage,
                    incoming_utxo.aocl_index,
                )
                .await;
            let restored_msmp = match restored_msmp_res {
                Ok(msmp) => {
                    // Verify that the restored MSMP is valid
                    if !ams_ref.ams().verify(ms_item, &msmp).await {
                        warn!("Restored MSMP is invalid. Skipping restoration of UTXO with AOCL index {}. Maybe this UTXO is on an abandoned chain? Or maybe it was spent?", incoming_utxo.aocl_index);
                        continue;
                    }

                    msmp
                }
                Err(err) => bail!("Could not restore MS membership proof. Got: {err}"),
            };

            // Add block info for restored MUTXO
            let confirming_block_digest = self
                .chain
                .archival_state()
                .canonical_block_digest_of_aocl_index(incoming_utxo.aocl_index)
                .await?
                .expect("Confirming block must exist");
            let confirming_block_header = self
                .chain
                .archival_state()
                .get_block_header(confirming_block_digest)
                .await
                .expect("Confirming block header must exist");

            let mut restored_mutxo = MonitoredUtxo::new_from_block_info(
                incoming_utxo.utxo,
                self.wallet_state.configuration.num_mps_per_utxo,
                incoming_utxo.aocl_index,
                restored_msmp.sender_randomness,
                restored_msmp.receiver_preimage,
                (
                    confirming_block_digest,
                    confirming_block_header.timestamp,
                    confirming_block_header.height,
                ),
            );

            if !is_true_archival {
                restored_mutxo.add_membership_proof_for_tip(tip_hash, restored_msmp);
            }

            self.wallet_state
                .wallet_db
                .insert_mutxo(restored_mutxo)
                .await;
            restored_mutxos += 1;
        }

        // Only set sync label if sync label was never set, since this function
        // only restores wallet databases when *no* membership proofs are known,
        // not merely if they are not synced. In other words: This function only
        // guarantees that all membership proofs are synced to current tip in
        // the case that all monitored UTXOs are new to the wallet database.
        if self.wallet_state.wallet_db.get_sync_label() == Digest::default() {
            self.wallet_state.wallet_db.set_sync_label(tip_hash).await;
        }

        self.wallet_state.wallet_db.persist().await;
        info!("Successfully restored {restored_mutxos} monitored UTXOs to wallet database");

        Ok(())
    }

    /// Restore mutator set membership proofs of all monitored UTXOs from an
    /// archival mutator set.
    ///
    /// If some monitored UTXOs in the wallet don't have any mutator set
    /// membership proofs (synced or not), then they must have an associated
    /// element in `new_utxos` argument. The order of the monitored UTXO with a
    /// missing membership proofs must match the order of the `new_utxos` input.
    ///
    /// # Panics
    ///
    ///  - If the archival mutator set is not synced to the current state tip.
    ///  - If recovery data is provided but out-of-order to the monitored UTXOs
    ///    that don't have any membership proofs.
    pub async fn restore_monitored_utxos_from_archival_mutator_set(&mut self) {
        let tip_hash = self.chain.tip_hash();
        let ams_ref = &self.chain.archival_state().archival_mutator_set;

        // Assert that archival mutator set is synced to current tip.
        // Otherwise, the function could proceed successfully but the resulting
        // membership proofs would be synced to some wrong block which is not
        // the tip.
        let asm_sync_label = ams_ref.get_sync_label();
        assert_eq!(
            tip_hash,
            asm_sync_label,
            "Error: sync label in archival mutator set database disagrees with \
            block tip. Archival mutator set must be synced to tip for successful \
            MUTXO recovery.\n\
            Possible causes: different or new genesis block; corrupt file system.\n\
            Possible solution: try deleting the database at `DATA_DIR/databases/`. \
            Get the value of `DATA_DIR` from the first message in the log, and \
            *do not* delete the wallet file or directory.\n\n\
            Tip:\n{};\nsync label:\n{}",
            tip_hash.to_hex(),
            asm_sync_label.to_hex()
        );

        let msa = self.chain.tip_mutator_set_after();
        let num_mutxos = self.wallet_state.wallet_db.monitored_utxos().len().await;
        trace!("monitored_utxos.len() = {num_mutxos}");
        let mut failures = vec![];
        let mut orphans = vec![];
        for i in 0..num_mutxos {
            let monitored_utxo = self
                .wallet_state
                .wallet_db
                .monitored_utxo_by_list_index(i)
                .await;

            if monitored_utxo.is_synced_to(tip_hash) {
                trace!("Not restoring because UTXO is marked as synced");
                continue;
            }

            let ms_item = Tip5::hash(&monitored_utxo.utxo);
            let aocl_leaf_index = monitored_utxo.aocl_leaf_index;
            let Ok(restored_msmp) = ams_ref
                .ams()
                .restore_membership_proof(
                    ms_item,
                    monitored_utxo.sender_randomness,
                    monitored_utxo.receiver_preimage,
                    aocl_leaf_index,
                )
                .await
            else {
                failures.push(aocl_leaf_index);
                warn!(
                    "Failed to restore mutator set membership proof for UTXO \
                with leaf index {aocl_leaf_index}.",
                );
                continue;
            };

            if monitored_utxo.spent == MonitoredUtxoSpentStatus::Unspent
                && !msa.verify(ms_item, &restored_msmp)
            {
                // If the UTXO was spent *and* its membership proof is invalid
                // after attempting to restore, then that expenditure must still
                // be canonical.
                // On the contrary, if the UTXO was spent and restoration
                // succeeded resulting in a valid membership proof, then that
                // expenditure was reverted. This type of event is the reason
                // why we do not filter out UTXOs that were marked as spent
                // before attempting to restore the membership proof.
                // However, if we get here -- not spent and invalid membership
                // proof after restoration -- then the most likely explanation
                // is that the UTXO only ever existed on a fork that is now
                // abandoned.
                orphans.push(aocl_leaf_index);
                warn!(
                    "Restored MSMP is invalid. Skipping restoration of UTXO with AOCL index {}. \
                 Maybe this UTXO is on an abandoned chain?",
                    aocl_leaf_index
                );
                continue;
            }

            // update storage.
            self.wallet_state
                .wallet_db
                .add_msmp_to_monitored_utxo(i, tip_hash, restored_msmp)
                .await;
        }

        self.wallet_state.wallet_db.set_sync_label(tip_hash).await;

        // Batch warning messages.
        if !failures.is_empty() {
            warn!(
                "Failed to restore mutator set membership proof for UTXOs with \
                AOCL leaf indices [{}].",
                failures.into_iter().join(", ")
            );
        }
        if !orphans.is_empty() {
            warn!(
                "Restored MSMPs are invalid for apparently unspent UTXOs with \
                AOCL leaf indices [{}]. Most likely explanation: the UTXOs \
                only ever existed on an orphaned branch.",
                orphans.into_iter().join(", ")
            );
        }
    }

    /// Fix mutator set membership proofs that are unsynced.
    ///
    /// This method fixes membership proofs that are synced to an old block,
    /// possibly even a block that lives on an abandoned chain. It does not work
    /// for corrupted membership proofs. It assumes that the node stores all
    /// historical blocks; it does not assume that the node stores an archival
    /// mutator set.
    ///
    /// The algorithm works as follows. For each unsynced monitored UTXO, start
    /// by finding a path connecting the block it is synced to, to the current
    /// tip. This path may involve some blocks to revert ("backwards"),
    /// certainly involves a latest universal common ancestor ("LUCA"), and
    /// probably involves some blocks to apply ("forwards"). As we walk this
    /// path, the mutator set membership proof of the monitored UTXO is modified
    /// in accordance with the mutator set update induced by the block in
    /// question, which could be a revert (backwards) or a regular apply
    /// (forwards).
    ///
    ///  Locking:
    ///   * acquires `monitored_utxos_lock` for write
    pub async fn resync_membership_proofs_from_stored_blocks(
        &mut self,
        tip_hash: Digest,
    ) -> Result<()> {
        // loop over all monitored utxos
        let num_mutxos = self.wallet_state.wallet_db.monitored_utxos().len().await;
        'outer: for i in 0..num_mutxos {
            let monitored_utxo = self
                .wallet_state
                .wallet_db
                .monitored_utxo_by_list_index(i)
                .await;

            // Ignore those MUTXOs that were marked as abandoned
            if monitored_utxo.abandoned_at.is_some() {
                continue;
            }

            // ignore synced ones
            if monitored_utxo.is_synced_to(tip_hash) {
                continue;
            }

            debug!(
                "Resyncing monitored UTXO number {}, with hash {}",
                i,
                Tip5::hash(&monitored_utxo.utxo)
            );

            let (confirming_block_digest, _, confirming_block_height) =
                monitored_utxo.confirmed_in_block;

            // try latest (block hash, membership proof) entry
            let Some((block_hash, mut membership_proof)) =
                monitored_utxo.get_latest_membership_proof_entry()
            else {
                warn!("No membership proof found for UTXO. Cannot restore from blocks");
                continue;
            };

            // request path-to-tip
            let (backwards, _luca, forwards) = self
                .chain
                .archival_state()
                .find_path(block_hash, tip_hash)
                .await;

            // after this point, we may be modifying it.
            let mut monitored_utxo = monitored_utxo.clone();

            // walk backwards, reverting
            for revert_block_hash in backwards {
                // Was the UTXO confirmed in this block? If so, there
                // is nothing we can do except orphan the UTXO: that
                // is, leave it without a synced membership proof.
                // Whenever current owned UTXOs are queried, one
                // should take care to filter for UTXOs that have a
                // membership proof synced to the current block tip.
                if confirming_block_digest == revert_block_hash {
                    warn!(
                        "Could not recover MSMP as transaction appears to be on an abandoned chain"
                    );
                    break 'outer;
                }

                let revert_block = self
                    .chain
                    .archival_state()
                    .get_block(revert_block_hash)
                    .await?
                    .unwrap();
                let revert_block_parent = self
                    .chain
                    .archival_state()
                    .get_block(revert_block.kernel.header.prev_block_digest)
                    .await?
                    .expect("All blocks that are reverted must have a parent, since genesis block can never be reverted.");
                let previous_mutator_set = revert_block_parent
                    .mutator_set_accumulator_after()
                    .expect("block from state must have mutator set after")
                    .clone();

                debug!("MUTXO confirmed at height {confirming_block_height}, reverting for height {} on abandoned chain", revert_block.kernel.header.height);

                // revert removals
                for removal_record in revert_block
                    .mutator_set_update(self.cli().network)
                    .expect("Stored block must have mutator set update")
                    .removals
                    .iter()
                    .rev()
                {
                    membership_proof.revert_update_from_remove(removal_record);
                }

                // revert additions
                membership_proof.revert_update_from_batch_addition(&previous_mutator_set);

                // unset spent_in_block field if the UTXO was spent in this block
                if let MonitoredUtxoSpentStatus::SpentIn {
                    block_hash: spent_block_hash,
                    ..
                } = monitored_utxo.spent
                {
                    if spent_block_hash == revert_block_hash {
                        monitored_utxo.spent = MonitoredUtxoSpentStatus::Unspent;
                    }
                }

                // assert valid (if unspent)
                assert!(monitored_utxo.spent != MonitoredUtxoSpentStatus::Unspent || previous_mutator_set
                    .verify(Tip5::hash(&monitored_utxo.utxo), &membership_proof), "Failed to verify monitored UTXO {monitored_utxo:?}\n against previous MSA in block {revert_block:?}");
            }

            // walk forwards, applying
            for apply_block_hash in forwards {
                // Was the UTXO confirmed in this block?
                // This can occur in some edge cases of forward-only
                // resynchronization. In this case, assume the
                // membership proof is already synced to this block.
                if confirming_block_digest == apply_block_hash {
                    continue;
                }

                let apply_block = self
                    .chain
                    .archival_state()
                    .get_block(apply_block_hash)
                    .await?
                    .unwrap();
                let predecessor_block = self
                    .chain
                    .archival_state()
                    .get_block(apply_block.kernel.header.prev_block_digest)
                    .await?;
                let mut block_msa = match &predecessor_block {
                    Some(block) => block
                        .mutator_set_accumulator_after()
                        .expect("block from archival state must have mutator set after")
                        .clone(),
                    None => MutatorSetAccumulator::default(),
                };
                let MutatorSetUpdate {
                    additions,
                    mut removals,
                } = apply_block
                    .mutator_set_update(self.cli().network)
                    .expect("block from archival state must have mutator set update");

                // apply additions
                for addition_record in &additions {
                    // keep removal records up-to-date
                    RemovalRecord::batch_update_from_addition(
                        &mut removals.iter_mut().collect_vec(),
                        &block_msa,
                    );

                    membership_proof
                        .update_from_addition(
                            Tip5::hash(&monitored_utxo.utxo),
                            &block_msa,
                            addition_record,
                        )
                        .expect("Could not update membership proof with addition record.");
                    block_msa.add(addition_record);
                }

                // apply removals
                let mut remaining_removal_records = removals;
                remaining_removal_records.reverse();
                while let Some(current_removal_record) = remaining_removal_records.pop() {
                    // keep removal records in sync
                    RemovalRecord::batch_update_from_remove(
                        &mut remaining_removal_records.iter_mut().collect_vec(),
                        &current_removal_record,
                    );

                    membership_proof.update_from_remove(&current_removal_record);
                    block_msa.remove(&current_removal_record);
                }

                assert_eq!(
                    block_msa.hash(),
                    apply_block.mutator_set_accumulator_after().unwrap().hash()
                );
            }

            // store updated membership proof
            self.wallet_state
                .wallet_db
                .add_msmp_to_monitored_utxo(i, tip_hash, membership_proof)
                .await;
        }

        // Update sync label and persist
        self.wallet_state.wallet_db.set_sync_label(tip_hash).await;
        self.wallet_state.wallet_db.persist().await;

        Ok(())
    }

    /// Mark as deleted all monitored UTXOs from abandoned chains with a depth
    /// deeper than `block_depth_threshold`. Use
    /// `prune_mutxos_of_unknown_depth = true` to mark MUTXOs from abandoned
    /// chains of unknown depth
    ///
    /// Returns the number of monitored UTXOs that were marked as abandoned.
    ///
    /// Locking:
    ///  * acquires `monitored_utxos` lock for write
    pub async fn prune_abandoned_monitored_utxos(
        &mut self,
        block_depth_threshold: usize,
    ) -> Result<usize> {
        const MIN_BLOCK_DEPTH_FOR_MUTXO_PRUNING: usize = 10;
        ensure!(
            block_depth_threshold >= MIN_BLOCK_DEPTH_FOR_MUTXO_PRUNING,
            "Cannot prune monitored UTXOs with a depth threshold less than \
            {MIN_BLOCK_DEPTH_FOR_MUTXO_PRUNING}. Got threshold {block_depth_threshold}"
        );

        // Find monitored_utxo for updating
        let current_tip_header = self.chain.tip().header();
        let current_tip_digest = self.chain.tip().hash();
        let current_tip_info: (Digest, Timestamp, BlockHeight) = (
            current_tip_digest,
            current_tip_header.timestamp,
            current_tip_header.height,
        );
        let num_mutxos = self.wallet_state.wallet_db.monitored_utxos().len().await;
        let mut removed_count = 0;
        for i in 0..num_mutxos {
            let mutxo = self
                .wallet_state
                .wallet_db
                .monitored_utxo_by_list_index(i)
                .await;

            // 1. Spent MUTXOs are not marked as abandoned, as there's no reason to maintain them
            //    once the spending block is buried sufficiently deep
            // 2. If synced to current tip, there is nothing more to do with this MUTXO
            // 3. If already marked as abandoned, we don't do that again
            if mutxo.spent != MonitoredUtxoSpentStatus::Unspent
                || mutxo.is_synced_to(current_tip_info.0)
                || mutxo.abandoned_at.is_some()
            {
                continue;
            }

            // MUTXO is neither spent nor synced. Mark as abandoned
            // if it was confirmed in block that is now abandoned,
            // and if that block is older than threshold.
            let (_, _, block_height_confirmed) = mutxo.confirmed_in_block;
            let depth = current_tip_header.height - block_height_confirmed + 1;

            let abandoned = depth >= block_depth_threshold as i128
                && mutxo.was_abandoned(self.chain.archival_state()).await;

            if abandoned {
                self.wallet_state
                    .wallet_db
                    .abandon_monitored_utxo(i, current_tip_info)
                    .await;
                removed_count += 1;
            }
        }

        Ok(removed_count)
    }

    pub async fn persist_wallet(&mut self) -> Result<()> {
        // flush wallet databases
        self.wallet_state.wallet_db.persist().await;
        Ok(())
    }

    /// Store the mutator sets after the tip and its nearest ancestors, for use
    /// when the node is started again.
    pub(crate) async fn store_recent_mutator_sets(&self) -> Result<()> {
        let data_dir = self.chain.archival_state().data_dir();
        self.chain
            .light_state()
            .store_recent_mutator_sets(&data_dir.recent_mutator_sets_file_path())
            .await
    }

    pub async fn flush_databases(&mut self) -> Result<()> {
        // flush wallet databases
        self.wallet_state.wallet_db.persist().await;

        // flush block_index database
        self.chain.archival_state_mut().block_index_db.flush().await;

        // persist archival_mutator_set
        self.chain
            .archival_state_mut()
            .archival_mutator_set
            .persist()
            .await;

        self.chain
            .archival_state_mut()
            .archival_block_mmr
            .persist()
            .await;

        if let Some(utxo_index) = &mut self.chain.archival_state_mut().utxo_index {
            utxo_index.persist().await;
        }

        debug!("Flushed all databases");

        Ok(())
    }

    /// Set the current tip to a stored block, identified by block hash.
    ///
    /// Assumes the block was stored (or is the genesis block), and if it is
    /// not canonical that there is a connecting path. Assumes furthermore that
    /// the node is archival. If any of these assumptions are not met then this
    /// function returns an error.
    ///
    /// # Panics
    ///
    /// - If the stored block is found but does not have a mutator set update.
    pub(crate) async fn set_tip_to_stored_block(&mut self, block_digest: Digest) -> Result<()> {
        ensure!(
            self.chain.is_archival_node(),
            "node must be archival in order to set tip to stored block"
        );

        // Read the block.
        let block = self
            .chain
            .archival_state()
            .get_block(block_digest)
            .await?
            .ok_or(anyhow::Error::msg(format!("unknown block {block_digest}")))?;

        let _ = self.set_new_tip_internal(block).await?;

        Ok(())
    }

    /// Update client's state with a new block.
    ///
    /// The new block is assumed to be valid, also wrt. to proof-of-work.
    /// The new block will be set as the new tip, regardless of its
    /// cumulative proof-of-work number.
    ///
    /// Returns a list of update-jobs that should be
    /// performed by this client.
    pub async fn set_new_tip(&mut self, new_block: Block) -> Result<Vec<MempoolUpdateJob>> {
        self.set_new_tip_internal(new_block).await
    }

    /// Store a block to client's state *without* marking this block as a new
    /// tip. No validation of block happens, as this is the caller's
    /// responsibility.
    pub(crate) async fn store_block_not_tip(&mut self, block: Block) -> Result<()> {
        crate::macros::log_scope_duration!();

        self.chain
            .archival_state_mut()
            .write_block_not_tip(&block)
            .await?;

        // Mempool is not updated, as it's only defined relative to the tip.
        // Wallet is not updated, as it can be synced to tip at any point.

        Ok(())
    }

    /// Make the block the tip, and update the archival mutator set with it,
    /// without writing to, or relying on, any historical blocks read from disk.
    ///
    /// Returns an error if the block's parent is not among the recent tips, or
    /// if the block spends an input twice. The stored tip is then unchanged.
    async fn set_new_tip_without_block_history(&mut self, new_tip: &Block) -> Result<()> {
        let parent = new_tip.header().prev_block_digest;
        let Some(abandoned) = self.chain.recent_mutator_sets().changes_after(parent) else {
            bail!(
                "Cannot set block {:x} as tip: its parent is not among the recent tips, and \
                 blocks are not stored.",
                new_tip.hash()
            );
        };

        // Store the tip first. If the node stops before the mutator set is
        // updated, the mutator set can be updated with the stored tip.
        let archival_state = self.chain.archival_state_mut();
        archival_state.write_tip_file(new_tip).await?;
        let updated = archival_state
            .update_mutator_set_without_stored_blocks(new_tip, &abandoned)
            .await;
        if updated.is_err() {
            self.chain
                .archival_state()
                .write_tip_file(self.chain.tip())
                .await?;
        }

        updated
    }

    /// Make the block that the search for a tip chose the tip, as
    /// [`Self::adopt_tip`] does, if that block has the given hash and this is
    /// a light node. This ends the search.
    ///
    /// If the node's own tip has at least as much work as the chosen block, the
    /// search ends without changing the tip.
    ///
    /// Returns whether the block was made the tip.
    pub(crate) async fn adopt_tip_chosen_by_search(&mut self, block_hash: Digest) -> Result<bool> {
        let chosen = self
            .net
            .tip_search
            .as_ref()
            .and_then(|tip_search| tip_search.chosen())
            .filter(|chosen| chosen.block.hash() == block_hash)
            .filter(|_| self.cli.node_type == NodeType::Light)
            .cloned();
        let Some(chosen) = chosen else {
            return Ok(false);
        };

        // It's safe to compare cumulative proof-of-work here since the chain
        // proof has verified the hash of the block before chain proof
        // activation, so we're guaranteed to be on the canonical chain.
        let own_work = self.chain.tip().header().cumulative_proof_of_work;
        if own_work >= chosen.block.header().cumulative_proof_of_work {
            self.net.tip_search = None;
            return Ok(false);
        }

        self.adopt_tip(chosen.block, &chosen.parent_accumulator)
            .await?;
        self.net.tip_search = None;

        Ok(true)
    }

    /// Make the block the tip without any of its ancestors. The block storage
    /// is left as it is.
    ///
    /// The archival mutator set is replaced with the one received from a peer.
    /// Returns an error, and changes nothing, if none was received that is the
    /// one after the block.
    async fn adopt_tip(
        &mut self,
        new_tip: Block,
        parent_mutator_set: &MutatorSetAccumulator,
    ) -> Result<()> {
        let archival_state = self.chain.archival_state_mut();
        archival_state
            .install_received_mutator_set(new_tip.hash())
            .await?;
        archival_state.write_tip_file(&new_tip).await?;
        *self.chain.light_state_mut() = LightState::new(new_tip, self.cli.network);
        let tip = self.chain.tip();

        // No transaction is known to be valid at a tip that is unrelated to
        // the previous one.
        let mempool_events = self.mempool.clear();
        self.mempool = Mempool::new(
            self.cli.max_mempool_size,
            self.cli.proving_capability(),
            tip,
        );

        self.wallet_state
            .update_wallet_state_with_new_block(parent_mutator_set, tip, false)
            .await;
        self.wallet_state
            .handle_mempool_events(mempool_events)
            .await;

        self.mining_state.block_proposal = BlockProposal::none();
        self.mining_state.exported_block_proposals.clear();
        self.mining_state.composer_work = None;

        Ok(())
    }

    /// Update client's state with a new block. Block is assumed to be valid,
    /// also wrt. to PoW. The received block will be set as the new tip,
    /// regardless of its accumulated PoW. or its validity.
    ///
    /// May also be used to set the tip back to any earlier block, including the
    /// genesis block. However, a path from the current tip to the new tip must
    /// be known.
    ///
    /// Returns a list of update-jobs that should be performed by this client.
    ///
    /// # Panics
    ///
    /// - If the new tip does not have a mutator set update.
    async fn set_new_tip_internal(&mut self, new_tip: Block) -> Result<Vec<MempoolUpdateJob>> {
        crate::macros::log_scope_duration!();

        let tx_kernel = new_tip.body().transaction_kernel();
        debug!(
            "Setting new tip. Tx kernel: Num inputs: {}; num ouputs: {}; num announcements: {}",
            tx_kernel.inputs.len(),
            tx_kernel.outputs.len(),
            tx_kernel.announcements.len()
        );

        debug!("Applying block to archival state.");
        if self.cli.node_type == NodeType::Archival {
            self.chain
                .archival_state_mut()
                .set_new_tip(&new_tip)
                .await?;
        } else {
            self.set_new_tip_without_block_history(&new_tip).await?;
        }

        // Avoid loading parent block from disk if we don't have to.
        debug!("Getting parent MSA.");
        let parent_ms_accumulator = match self
            .chain
            .recent_mutator_sets()
            .mutator_set_by_block_digest(new_tip.header().prev_block_digest)
        {
            Some(parent_ms_accumulator) => Some(parent_ms_accumulator),
            None => self
                .chain
                .archival_state()
                .get_tip_parent()
                .await
                .map(|parent| {
                    parent
                        .mutator_set_accumulator_after()
                        .expect("block from archival state must have mutator set after")
                }),
        };

        let previous_height = self.chain.light_state().tip().header().height;

        debug!("Updating light state.");
        self.chain.light_state_mut().update(new_tip);
        let tip: &Block = self.chain.tip();

        // Update mempool with UTXOs from this block. This is done by
        // removing all transaction that became invalid/was mined by this
        // block. Also returns the list of update-jobs that should be
        // performed by this client.
        debug!("Applying block to mempool.");

        // Prune based on timestamps, before block update. Ensures that retired
        // transactions are not upgraded on this machine.
        let mut mempool_events = self.mempool.prune_stale_transactions();

        let (update_events, mut update_jobs) = self.mempool.update_with_block(tip)?;
        mempool_events.extend(update_events);

        let network = self.cli().network;
        let previous_rules = ConsensusRuleSet::infer_from(network, previous_height);
        let new_rules = ConsensusRuleSet::infer_from(network, tip.header().height);
        if previous_rules != new_rules {
            info!("Blockchain rules changed! From {previous_rules} to {new_rules}.");
        }

        // Do not attempt to maintain the mempool across a fork that changes
        // what a transaction's proof must satisfy.
        if !single_proof_claims_agree(previous_rules, new_rules) {
            info!("Clearing mempool.");

            let clear_events = self.mempool.clear();
            mempool_events.extend(clear_events);
            update_jobs.clear();
        }

        // Sanity check: If no parent is known, new block must be the genesis
        // block.
        if parent_ms_accumulator.is_none() {
            assert_eq!(
                self.chain.archival_state().genesis_block().hash(),
                tip.hash(),
                "If no parent is known, new tip must be the genesis block"
            );
        }

        // update wallet state with relevant UTXOs from this block. If we can
        // avoid it, we don't maintain the membership proofs in the wallet
        // since this is very slow. It's faster to read them from the archival
        // mutator set that we already updated above.
        let maintain_mps_in_wallet = !self.is_true_archival();

        debug!("Applying block to wallet.");
        self.wallet_state
            .update_wallet_state_with_new_block(
                &parent_ms_accumulator.unwrap_or_default(),
                tip,
                maintain_mps_in_wallet,
            )
            .await;

        debug!("Applying block mempool events.");
        self.wallet_state
            .handle_mempool_events(mempool_events)
            .await;

        // Reset block proposal-related data as it pertains to the previous tip,
        // not the new tip.
        self.mining_state.block_proposal = BlockProposal::none();
        self.mining_state.exported_block_proposals.clear();
        self.mining_state.composer_work = None;

        debug!("Done setting new tip.");
        Ok(update_jobs)
    }

    /// resync membership proofs
    pub async fn resync_membership_proofs(&mut self) -> Result<()> {
        // Do not fix memberhip proofs if node is in sync mode, as we would otherwise
        // have to sync many times, instead of just *one* time once we have caught up.
        if self.net.sync_anchor.is_some() {
            debug!("Not syncing MS membership proofs because we are syncing");
            return Ok(());
        }

        // is it necessary?
        let current_tip_digest = self.chain.tip().hash();
        if self
            .wallet_state
            .is_synced_to(current_tip_digest, self.is_true_archival())
            .await
        {
            debug!("Membership proof syncing not needed");
            return Ok(());
        }

        // do we have an archival mutator set?
        if self.chain.is_archival_node() {
            self.restore_monitored_utxos_from_archival_mutator_set()
                .await;
            return Ok(());
        }

        // do we have blocks?
        // This code is now dead, because we restore from the archival mutator
        // set, but we keep it for now since we want to preserve the way of
        // restoring membership proofs from blocks for a future light client.
        if self.chain.is_archival_node() {
            return self
                .resync_membership_proofs_from_stored_blocks(current_tip_digest)
                .await;
        }

        // request blocks from peers
        todo!("We don't yet support non-archival nodes");
    }

    pub(crate) async fn response_to_sync_challenge(
        &self,
        sync_challenge: SyncChallenge,
    ) -> Result<SyncChallengeResponse> {
        async fn fetch_block_pair(
            state: &GlobalState,
            child_digest: Digest,
        ) -> Option<(Block, Block)> {
            let child = state
                .chain
                .archival_state()
                .get_block(child_digest)
                .await
                .expect("fetching block from archival state should work.");
            let Some(child) = child else {
                warn!("Got sync challenge for unknown tip");

                return None;
            };
            if child.header().height < 2.into() {
                warn!("Got sync challenge for tip of too low height; cannot send genesis block");

                return None;
            }

            let parent_digest = child.header().prev_block_digest;
            let parent = state
                .chain
                .archival_state()
                .get_block(parent_digest)
                .await
                .expect("fetching block from archival state should work.")
                .expect(
                    "parent of known block from archival state must exist, if height exceeds 1.",
                );

            Some((parent, child))
        }

        let Some((tip_parent, tip)) = fetch_block_pair(self, sync_challenge.tip_digest).await
        else {
            bail!("could not fetch tip and tip predecessor");
        };

        let tip_height = tip.header().height;
        ensure!(
            tip_height >= (SYNC_CHALLENGE_POW_WITNESS_LENGTH as u64).into(),
            "tip height {tip_height} is too small for sync mode",
        );

        let mut block_pairs: Vec<(TransferBlock, TransferBlock)> = vec![];
        let mut block_mmr_mps = vec![];
        for child_height in sync_challenge.challenges {
            ensure!(
                child_height >= 2u64.into(),
                "challenge asks for genesis block",
            );
            ensure!(
                child_height < tip.header().height,
                "challenge asks for height that's not ancestor to tip.",
            );

            let Some(child_digest) = self
                .chain
                .archival_state()
                .archival_block_mmr
                .ammr()
                .try_get_leaf(child_height.into())
                .await
            else {
                bail!("could not get leaf from archival block mmr");
            };
            let Some((p, c)) = fetch_block_pair(self, child_digest).await else {
                bail!("could not fetch indicated block pair");
            };

            // Notice that the MMR membership proofs are relative to an MMR
            // where the tip digest *has* been added. So it is not relative to
            // the block MMR accumulator present in the tip block, as it only
            // refers to its ancestors. Rather, it's relative to the block MMR
            // accumulator present in the tip's child.
            block_mmr_mps.push(
                self.chain
                    .archival_state()
                    .archival_block_mmr
                    .ammr()
                    .prove_membership_relative_to_smaller_mmr(
                        child_height.into(),
                        tip_height.next().into(),
                    )
                    .await,
            );
            block_pairs.push((
                p.try_into()
                    .expect("blocks from archive must be transferable"),
                c.try_into()
                    .expect("blocks from archive must be transferable"),
            ));
        }

        let mut pow_witnesses: Vec<BlockHeaderWithBlockHashWitness> = vec![];
        let mut block_hash = tip.hash();
        while pow_witnesses.len() < SYNC_CHALLENGE_POW_WITNESS_LENGTH {
            let pow_witness = self
                .chain
                .archival_state()
                .block_header_with_hash_witness(block_hash)
                .await
                .unwrap_or_else(|| {
                    panic!("Pow-witness for block with hash {block_hash} must exist")
                });
            block_hash = pow_witness.header().prev_block_digest;
            pow_witnesses.push(pow_witness);
        }

        let response = SyncChallengeResponse {
            tip: tip
                .try_into()
                .expect("All blocks from archival state should be transferable."),
            tip_parent: tip_parent
                .try_into()
                .expect("All blocks from archival state should be transferable."),
            blocks: block_pairs.try_into().unwrap(),
            membership_proofs: block_mmr_mps.try_into().unwrap(),
            pow_witnesses: pow_witnesses.try_into().unwrap(),
        };

        Ok(response)
    }

    #[inline]
    pub fn cli(&self) -> &cli_args::Args {
        &self.cli
    }

    pub(crate) fn proving_capability(&self) -> TxProvingCapability {
        self.cli().proving_capability()
    }

    pub(crate) fn min_gobbling_fee(&self) -> NativeCurrencyAmount {
        self.cli().min_gobbling_fee
    }

    pub(crate) fn gobbling_fraction(&self) -> f64 {
        self.cli().gobbling_fraction
    }

    pub(crate) fn max_num_proofs(&self) -> usize {
        self.cli().max_num_proofs
    }

    /// Returns the most favorable transaction for proof updating from the
    /// mempool. Returns an upgrade job for a transaction that is not synced.
    /// Does not perform the actual upgrade, only collects witness data required
    /// to execute it.
    ///
    /// Favors transactions based on upgrade priority first, fee density
    /// second.
    ///
    /// Returns none if no transaction in the mempool is in need of upgrading
    /// or if transaction in need of upgrading does not provide enough
    /// incentive.
    pub(crate) async fn preferred_update_job_from_mempool(
        &self,
        min_gobbling_fee: NativeCurrencyAmount,
        tx_upgrade_filter: TxUpgradeFilter,
    ) -> Option<UpdateMutatorSetDataJob> {
        let (old_kernel, old_proof, upgrade_priority) =
            self.mempool.preferred_update(tx_upgrade_filter)?;

        let gobbling_potential = NativeCurrencyAmount::zero();
        let upgrade_incentive =
            upgrade_priority.incentive_given_gobble_potential(gobbling_potential);
        if !upgrade_incentive.upgrade_is_worth_it(min_gobbling_fee) {
            return None;
        }

        self.update_single_proof_job(
            old_kernel.to_owned(),
            old_proof.to_owned(),
            upgrade_incentive,
        )
        .await
        .ok()
    }

    /// Shared, read-only access to the mempool.
    ///
    /// This is the only way to reach the mempool from outside the `state`
    /// module: it hands out a `&Mempool`, never `&mut`, so mutation stays
    /// funneled through the event-emitting `mempool_*` gateway methods. See the
    /// `mempool` field's documentation for the rationale.
    pub fn mempool(&self) -> &Mempool {
        &self.mempool
    }

    /// Remove one transaction from the mempool and notify wallet of changes.
    pub(crate) async fn mempool_remove(&mut self, transaction_id: TransactionKernelId) {
        let events = self.mempool.remove(transaction_id);
        self.wallet_state.handle_mempool_events(events).await;
    }

    /// Record that upgrading the proofs of these transactions failed, so the
    /// proof upgrader picks a different candidate next time.
    ///
    /// Produces no mempool events: nothing is removed, the transactions are
    /// only passed over until the next block arrives.
    pub(crate) fn mempool_record_upgrade_failure(
        &mut self,
        txids: impl IntoIterator<Item = TransactionKernelId>,
    ) {
        self.mempool.record_upgrade_failure(txids);
    }

    /// clears all Tx from mempool and notifies wallet of changes.
    pub async fn mempool_clear(&mut self) {
        let events = self.mempool.clear();
        self.wallet_state.handle_mempool_events(events).await
    }

    /// adds Tx to mempool and notifies wallet of change. value represents
    /// the value that the transaction has to caller.
    pub async fn mempool_insert(&mut self, transaction: Transaction, priority: UpgradePriority) {
        let events = self.mempool.insert(transaction, priority);
        self.wallet_state.handle_mempool_events(events).await
    }

    /// adds link tx to mempool and notifies wallet of change. value represents
    /// the value that the link transaction has to caller.
    pub async fn mempool_insert_link(&mut self, link_tx: LinkTx, priority: UpgradePriority) {
        let events = self.mempool.insert_link(link_tx, priority);
        self.wallet_state.handle_mempool_events(events).await
    }

    /// prunes stale tx in mempool and notifies wallet of changes.
    pub async fn mempool_prune_stale_transactions(&mut self) {
        let events = self.mempool.prune_stale_transactions();
        self.wallet_state.handle_mempool_events(events).await
    }

    /// Update the primitive witness of a mempool transaction. Inserts the
    /// transaction into the mempool if it's not already there.
    pub(crate) async fn mempool_update_primitive_witness(
        &mut self,
        transaction_id: TransactionKernelId,
        new_primitive_witness: PrimitiveWitness,
    ) {
        let events = self
            .mempool
            .update_primitive_witness(transaction_id, new_primitive_witness);
        self.wallet_state.handle_mempool_events(events).await
    }

    pub(crate) async fn upgrade_proof_collection_job(
        &self,
        kernel: TransactionKernel,
        proof: ProofCollection,
        upgrade_incentive: UpgradeIncentive,
    ) -> Result<ProofCollectionToSingleProof> {
        let Some(transaction_msa) = self
            .chain
            .archival_state()
            .ancestor_mutator_set(
                kernel.mutator_set_hash,
                SEARCH_DEPTH_FOR_BLOCKS_FOR_MS_UPDATE,
            )
            .await
        else {
            bail!("Could not find mutator set update for update job");
        };

        let (fee_address, fee_address_preimage) = self.mining_rewards_address();

        Ok(ProofCollectionToSingleProof::new(
            kernel,
            proof,
            transaction_msa,
            upgrade_incentive,
            fee_address,
            fee_address_preimage,
        ))
    }

    /// Return the update job for the single proof-backed transaction that is
    /// required to get the transaction back into a synced state.
    ///
    /// Does not perform any proof upgrading, only returns the witness data
    /// required to construct a synced single proof.
    pub(crate) async fn update_single_proof_job(
        &self,
        old_kernel: TransactionKernel,
        old_proof: NeptuneProof,
        upgrade_incentive: UpgradeIncentive,
    ) -> Result<UpdateMutatorSetDataJob> {
        let inputs = old_kernel
            .inputs
            .iter()
            .map(|removal_record| removal_record.absolute_indices)
            .collect::<Vec<_>>();
        let msa_lookup_result = self
            .chain
            .archival_state()
            .catch_up_to_tip(
                old_kernel.mutator_set_hash,
                &inputs,
                SEARCH_DEPTH_FOR_BLOCKS_FOR_MS_UPDATE,
            )
            .await;

        let Some((old_msa, catch_up)) = msa_lookup_result else {
            bail!("Could not find mutator set update for update job");
        };

        ensure!(
            old_msa.hash() != catch_up.new_mutator_set.hash(),
            "No update needed"
        );

        let consensus_rule_set = self.consensus_rule_set();
        Ok(UpdateMutatorSetDataJob::new(
            old_kernel,
            old_proof,
            old_msa,
            catch_up,
            upgrade_incentive,
            consensus_rule_set,
        ))
    }

    /// Read all blocks contained in the specified directory and store these to
    /// the archival state.
    ///
    /// Will ignore blocks that are already known to this node but logs a
    /// warning when such blocks are encountered. Will return an error if any
    /// processed block is either invalid or does not have sufficient PoW, iff
    /// block validation is specified.
    ///
    /// Can be used to bootstrap the node without having to download all blocks
    /// from a peer. Assumes the same file structure as is created in the
    /// directory of blocks under normal operations of the node software, i.e.
    /// where blocks are mined locally or received from peers.
    ///
    /// Returns the number of blocks read from the directory.
    pub async fn import_blocks_from_directory(
        &mut self,
        directory: &Path,
        flush_period: usize,
        validate_blocks: bool,
    ) -> Result<usize> {
        debug!(
            "Reading all blocks from directory '{}'",
            directory.to_string_lossy()
        );
        let block_file_paths = ArchivalState::read_block_file_names_from_directory(directory)?;
        let mut num_stored_blocks = 0;
        let mut predecessor = self.chain.tip().clone();
        let network = self.cli.network;
        let canon_threshold = ConsensusRuleSet::latest_checkpoint(network);

        for block_file_path in block_file_paths {
            let blocks = ArchivalState::blocks_from_file_without_record(&block_file_path).await?;

            // Blocks are assumed to be stored in-order in the file.
            for block in blocks {
                let block_height = block.header().height;

                if validate_blocks {
                    let prev_block_digest = block.header().prev_block_digest;

                    // Ensure we have the right predecessor, in case block data
                    // contains reorganizations.
                    let predecessor = if prev_block_digest == predecessor.hash() {
                        predecessor.clone()
                    } else {
                        match self
                            .chain
                            .archival_state()
                            .get_block(prev_block_digest)
                            .await?
                        {
                            Some(pred) => pred,
                            None => {
                                bail!("Failed to find parent of block of height {block_height}");
                            }
                        }
                    };

                    let validity = block
                        .validate(&predecessor, Timestamp::now(), network)
                        .await;

                    if let Err(error) = validity {
                        // Skip/ignore invalid blocks that were explicitly
                        // canonized.
                        if block_height <= canon_threshold {
                            debug!("Invalid block: {error}");
                            debug!("Skipping invalid block of height {block_height} prior to checkpoint");
                            continue;
                        }

                        bail!(
                            "Attempted to process a block from {} \
                        which is invalid. Block height: {block_height}. Error: {error}",
                            block_file_path.to_string_lossy()
                        );
                    }
                    ensure!(
                        block.has_proof_of_work(network, predecessor.header()),
                        "Attempted to process a block from {} \
                        which does not have required PoW amount. \
                        Block height: {block_height}.",
                        block_file_path.to_string_lossy()
                    );
                }

                let block_is_new = !self
                    .chain
                    .archival_state()
                    .block_is_stored(block.hash())
                    .await;
                if !block_is_new {
                    warn!(
                        "Attempted to process a block from {} \
                        which was already known. Block height: {block_height}.",
                        block_file_path.to_string_lossy()
                    );
                    continue;
                }

                self.set_new_tip_internal(block.clone()).await.unwrap();
                info!("Updated state with block of height {block_height}.");
                num_stored_blocks += 1;
                predecessor = block;

                if flush_period != 0 && num_stored_blocks % flush_period == 0 {
                    self.flush_databases().await?;
                    info!("Flushed databases after {num_stored_blocks} blocks.");
                }
            }
        }

        self.flush_databases().await?;

        Ok(num_stored_blocks)
    }
}

#[cfg(any(test, feature = "test-helpers"))]
mod state_test_helpers {
    use super::*;

    impl GlobalState {
        /// The canonical blocks at the given heights, each with its
        /// authentication path relative to the archival block MMR.
        ///
        /// # Panics
        ///
        /// Panics if any of the heights lies beyond the tip.
        pub async fn blocks_with_authentication_paths(
            &self,
            heights: std::ops::RangeInclusive<u64>,
        ) -> Vec<(Block, tasm_lib::twenty_first::prelude::MmrMembershipProof)> {
            let mut entries = vec![];
            for height in heights {
                let block = self
                    .chain
                    .archival_state()
                    .canonical_block_by_height(height.into())
                    .await
                    .expect("block height must be known");
                let auth_path = self
                    .chain
                    .archival_state()
                    .archival_block_mmr
                    .ammr()
                    .prove_membership_async(height)
                    .await;
                entries.push((block, auth_path));
            }

            entries
        }

        /// Mock the timestamp seen by the mempool.
        pub fn mock_mempool_time(&mut self, mock_now: Timestamp) {
            self.mempool.with_mocked_now(mock_now);
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use itertools::Itertools;
    use macro_rules_attr::apply;
    use neptune_consensus::block::block_transaction::BlockTransaction;
    use neptune_consensus::block::test_helpers::invalid_block_with_transaction;
    use neptune_consensus::block::test_helpers::invalid_empty_block;
    use neptune_consensus::block::test_helpers::invalid_empty_block_with_timestamp;
    use neptune_consensus::block::Block;
    use neptune_consensus::proof_abstractions::tasm::program::TritonVmProofJobOptions;
    use neptune_consensus::proof_abstractions::triton_vm_job_queue::TritonVmJobQueue;
    use neptune_consensus::transaction::lock_script::LockScript;
    use neptune_consensus::transaction::transaction_kernel::TransactionKernelModifier;
    use neptune_consensus::transaction::utxo::Utxo;
    use neptune_mutator_set::ms_membership_proof::MsMembershipProof;
    use neptune_mutator_set::removal_record::RemovalRecord;
    use neptune_primitives::network::Network;
    use neptune_wallet::address::generation_address::GenerationReceivingAddress;
    use neptune_wallet::address::generation_address::GenerationSpendingKey;
    use neptune_wallet::address::KeyType;
    use neptune_wallet::address::ReceivingAddress;
    use neptune_wallet::expected_utxo::ExpectedUtxo;
    use neptune_wallet::expected_utxo::UtxoNotifier;
    use neptune_wallet::mock_block::make_mock_block;
    use neptune_wallet::mock_block::make_mock_block_with_inputs_and_outputs;
    use neptune_wallet::transaction_output::TxOutput;
    use neptune_wallet::transaction_output::TxOutputList;
    use neptune_wallet::utxo_notification::UtxoNotificationMedium;
    use neptune_wallet::utxo_notification::UtxoNotificationPayload;
    use neptune_wallet::wallet_entropy::WalletEntropy;
    use num_traits::CheckedSub;
    use num_traits::Zero;
    use rand::random;
    use rand::rngs::StdRng;
    use rand::seq::SliceRandom;
    use rand::RngExt;
    use rand::SeedableRng;
    use tracing_test::traced_test;

    use super::*;
    use crate::application::loops::mine_loop::tests::make_coinbase_transaction_from_state_lock;
    use crate::state::transaction::tx_creation_config::TxCreationConfig;
    use crate::state::wallet::wallet_status::WalletStatusExportFormat;
    use crate::tests::shared::blocks::fake_valid_block_proposal_successor_for_test;
    use crate::tests::shared::blocks::guess_for_tests;
    use crate::tests::shared::globalstate::mock_genesis_global_state;
    use crate::tests::shared::globalstate::state_with_premine_and_self_mined_blocks;
    use crate::tests::shared::mock_tx::send_coins;
    use crate::tests::shared::wallet_state_has_all_valid_mps;
    use crate::tests::shared_tokio_runtime;

    impl GlobalStateLock {
        /// Set tip to a block that we composed.
        pub async fn set_new_self_composed_tip(
            &mut self,
            new_block: Block,
            composer_reward_utxo_infos: Vec<ExpectedUtxo>,
        ) -> Result<Vec<MempoolUpdateJob>> {
            let mut state = self.lock_guard_mut().await;
            state
                .wallet_state
                .add_expected_utxos(composer_reward_utxo_infos)
                .await;
            state.set_new_tip(new_block).await
        }

        /// Test helper function for fine control of CLI parameters.
        pub async fn set_cli(&mut self, cli: cli_args::Args) {
            self.lock_guard_mut().await.cli = cli.clone();
            self.cli = cli;
        }
    }

    /// Trip-wire guarding [`GlobalState`]'s `mempool` field visibility.
    ///
    /// The field is private on purpose (see its docs): that is what forces all
    /// mutation through the event-emitting `mempool_*` gateway. This test reads
    /// this very source file and fails if a visibility modifier ever appears
    /// before the declaration. The search needle is built at runtime so this
    /// test's own text cannot match itself.
    #[test]
    fn mempool_field_is_private() {
        let src = include_str!("mod.rs");
        let needle = format!("mempool{} Mempool", ':');
        let mut found = 0;
        for (idx, _) in src.match_indices(&needle) {
            found += 1;
            let prefix = src[..idx].trim_end_matches(' ');
            assert!(
                prefix.ends_with('\n'),
                "GlobalState.mempool must remain private: a visibility modifier was \
                 found before a `{needle}` declaration. Keep the field private and \
                 route access through GlobalState::mempool() or a mempool_* method."
            );
        }
        assert!(
            found >= 1,
            "expected to find the mempool field declaration in state/mod.rs"
        );
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum AnnouncementScanMode {
        /// Rescan for announced incoming over a range of blocks.
        Range,

        /// Rescan for announced incoming with help from the UTXO index. Only
        /// works for nodes that maintain a UTXO index.
        FlagIndex,
    }

    impl GlobalStateLock {
        /// Set to force wallet to maintain its own mutator set membership
        /// proofs. If not set, then membership proofs are handled by the
        /// `ArchivalMutatorSet` in case any such is maintained. Used by tests
        /// to verify correct mutator set membership proof maintanence, usually
        /// across reorganizations.
        async fn force_wallet_membership_proof_maintance(&mut self) {
            self.lock_mut(|x| x.force_wallet_membership_proof_maintance = true)
                .await;
        }
    }

    impl GlobalState {
        /// Rescan the specified (inclusive) range of blocks for transactions
        /// involving all keys known to the wallet.
        ///
        /// # Panics
        /// - If start block height is greater than end block height
        ///
        /// Only included as a test function since caller should always specify
        /// the specific kind of rescan that they want, not use a catch-all,
        /// since all these functions can be somewhat slow.
        async fn rescan_wallet(
            &mut self,
            first: BlockHeight,
            last: BlockHeight,
            announcement_scan_mode: AnnouncementScanMode,
        ) -> Result<()> {
            assert!(
                first <= last,
                "Must call function with a non-empty range. Got range: {first}..={last}."
            );

            // All incoming UTXOs must be registered before handling the spending of
            // UTXOs, otherwise spends will not be registered.
            let known_keys: Vec<SpendingKey> =
                self.wallet_state.get_all_known_spending_keys().collect();
            let known_guessers: HashMap<GuesserReceiverData, Digest> = known_keys
                .iter()
                .map(|key| (key.guesser_receiver_data(), key.privacy_preimage()))
                .collect();
            self.rescan_guesser_rewards(first, last, &known_guessers)
                .await;

            match announcement_scan_mode {
                AnnouncementScanMode::Range => {
                    self.rescan_announced_incoming(known_keys, first, last)
                        .await?
                }
                AnnouncementScanMode::FlagIndex => {
                    self.rescan_announced_incoming_from_flag_index(known_keys, first, last)
                        .await?
                }
            }

            self.rescan_expected_incoming(first, last).await;
            self.rescan_outgoing().await?;

            Ok(())
        }

        /// Rescan the specified (inclusive) range of blocks for transactions
        /// involving all keys known to the wallet. Only works for nodes that
        /// maintain a UTXO index.
        ///
        /// # Warning
        ///
        /// Does not work if any key in question has matching
        /// [`AnnouncementFlag`]s in more than
        /// [MAX_NUM_BLOCKS_IN_LOOKUP_LIST] blocks.
        ///
        /// # Panics
        /// - If start block height is greater than end block height
        ///
        /// Only included as a test function since caller should always specify
        /// the specific kind of rescan that they want, not use a catch-all,
        /// since all these functions can be somewhat slow.
        ///
        /// [MAX_NUM_BLOCKS_IN_LOOKUP_LIST]: neptune_archive::rusty_utxo_index::MAX_NUM_BLOCKS_IN_LOOKUP_LIST
        pub(crate) async fn rescan_announced_incoming_from_flag_index(
            &mut self,
            keys: Vec<SpendingKey>,
            first: BlockHeight,
            last: BlockHeight,
        ) -> Result<()> {
            assert!(
                first <= last,
                "Must call function with a non-empty range. Got range: {first}..={last}."
            );

            ensure!(
                self.chain.archival_state().utxo_index.is_some(),
                "Only works when UTXO index is maintained"
            );

            let all_keys: HashMap<AnnouncementFlag, SpendingKey> = keys
                .into_iter()
                .map(|key| ((&key.to_address()).into(), key))
                .collect();
            let announcement_flags: HashSet<AnnouncementFlag> = all_keys.keys().copied().collect();

            let relevant_blocks = self
                .chain
                .archival_state()
                .utxo_index
                .as_ref()
                .unwrap()
                .blocks_by_announcement_flags(&announcement_flags)
                .await;

            for block_height in relevant_blocks {
                self.rescan_single_block_announced_incoming(&all_keys, block_height.into())
                    .await?;
            }

            Ok(())
        }

        /// Produce a list of *all* [`UnlockedUtxo`]s spendable now.
        ///
        /// This is a convenience function applying common-case sane default
        /// strategies. While it is concretely inefficient, for small casual users
        /// that inefficiency is barely noticeable. In particular, this function
        /// does not apply a UTXO selection policy. For more fine-grained control
        /// and performance, go via the transaction creation API -- more
        /// specifically, the
        /// [`InputSelector`](crate::api::tx_initiation::builder::input_selector::InputSelector)
        /// .
        pub(crate) async fn wallet_spendable_inputs(&self) -> TxInputs {
            let now = Timestamp::now();
            self.wallet_spendable_inputs_at_time(now).await
        }
    }

    mod helper {

        use futures::future;
        use neptune_consensus::transaction::utxo_triple::UtxoTriple;
        use neptune_mutator_set::addition_record::AdditionRecord;

        use super::*;

        /// Create 3 branches and return them in an array.
        ///
        /// First two branches share common ancestor `first_for_0_1`, last
        /// branch starts from `first_for_2`. All branches have the same length.
        /// All branches are populated with non-trivial inputs and outputs.
        pub(crate) async fn make_3_branches(
            network: Network,
            first_for_0_1: &Block,
            first_for_2: &Block,
            num_blocks_per_branch: usize,
            coinbase_recipient: &GenerationSpendingKey,
        ) -> [Vec<Block>; 3] {
            make_branches(
                network,
                [first_for_0_1, first_for_0_1, first_for_2],
                [num_blocks_per_branch; 3],
                coinbase_recipient,
            )
            .await
        }

        pub(crate) fn make_one_branch(
            network: Network,
            first_block: &Block,
            branch_length: usize,
            coinbase_recipient: &GenerationSpendingKey,
            seed: [u8; 32],
        ) -> Vec<Block> {
            let mut rng = StdRng::from_seed(seed);
            let mut branch = Vec::with_capacity(branch_length);

            let mut block: Block = first_block.clone();
            let mut spendable_utxos: Vec<(Utxo, MsMembershipProof, AdditionRecord)> = vec![];
            for _ in 0..branch_length {
                let mut mutator_set_accumulator = block.mutator_set_accumulator_after().unwrap();

                // produce removal records
                let num_removal_records = rng.random_range(0..=spendable_utxos.len());
                let mut inputs = vec![];
                for _ in 0..num_removal_records {
                    let index = rng.random_range(0..spendable_utxos.len());
                    let (utxo, ms_membership_proof, _addition_record) =
                        spendable_utxos.swap_remove(index);
                    let item = Tip5::hash(&utxo);
                    assert!(mutator_set_accumulator.verify(item, &ms_membership_proof));

                    let removal_record = mutator_set_accumulator.drop(item, &ms_membership_proof);

                    assert!(mutator_set_accumulator.can_remove(&removal_record));
                    inputs.push(removal_record);
                }

                // produce addition records
                let mut outputs = vec![];
                let mut new_spendable_utxos = vec![];
                let num_outputs = rng.random_range(0..10);
                for _ in 0..num_outputs {
                    let utxo = Utxo::new_native_currency(
                        LockScript::anyone_can_spend().hash(),
                        NativeCurrencyAmount::coins(rng.random_range(0..100)),
                    );
                    let sender_randomness: Digest = rng.random();
                    let receiver_preimage: Digest = rng.random();

                    let utxo_triple = UtxoTriple {
                        utxo: utxo.clone(),
                        sender_randomness,
                        receiver_digest: receiver_preimage.hash(),
                    };
                    let addition_record = utxo_triple.addition_record();
                    outputs.push(addition_record);

                    new_spendable_utxos.push((utxo, sender_randomness, receiver_preimage));
                }

                // produce block
                let (next_block, _) = make_mock_block_with_inputs_and_outputs(
                    &block,
                    inputs.clone(),
                    outputs.clone(),
                    None,
                    coinbase_recipient.to_owned(),
                    rng.random(),
                    network,
                );
                branch.push(next_block.clone());
                let mut test_msa = block.mutator_set_accumulator_after().unwrap();
                block = next_block;

                // update membership proofs
                let mutator_set_update = block.mutator_set_update(network).unwrap();
                let MutatorSetUpdate {
                    additions,
                    mut removals,
                } = mutator_set_update;

                assert_eq!(mutator_set_accumulator, test_msa);

                // ... with addition records
                for addition_record in additions {
                    for (utxo, ms_membership_proof, _addition_record) in &mut spendable_utxos {
                        ms_membership_proof
                            .update_from_addition(
                                Tip5::hash(utxo),
                                &mutator_set_accumulator,
                                &addition_record,
                            )
                            .unwrap();
                    }

                    // if the addition record is our own, collect a membership proof for it
                    if let Some((utxo, sender_randomness, receiver_preimage)) = new_spendable_utxos
                        .iter()
                        .find(|(utxo, sender_randomness, receiver_preimage)| {
                            let utxo_triple = UtxoTriple {
                                utxo: utxo.clone(),
                                sender_randomness: *sender_randomness,
                                receiver_digest: receiver_preimage.hash(),
                            };
                            utxo_triple.addition_record() == addition_record
                        })
                    {
                        let ms_membership_proof = mutator_set_accumulator.prove(
                            Tip5::hash(utxo),
                            *sender_randomness,
                            *receiver_preimage,
                        );

                        let mut new_test_msa = mutator_set_accumulator.clone();
                        new_test_msa.add(&addition_record);
                        assert!(new_test_msa.verify(Tip5::hash(utxo), &ms_membership_proof));

                        spendable_utxos.push((utxo.clone(), ms_membership_proof, addition_record));
                    }

                    RemovalRecord::batch_update_from_addition(
                        &mut removals.iter_mut().collect_vec(),
                        &mutator_set_accumulator,
                    );

                    mutator_set_accumulator.add(&addition_record);
                }

                // ... and with removal records
                removals.reverse();
                while let Some(removal_record) = removals.pop() {
                    for (_utxo, ms_membership_proof, _addition_record) in &mut spendable_utxos {
                        ms_membership_proof.update_from_remove(&removal_record);
                    }

                    RemovalRecord::batch_update_from_remove(
                        &mut removals.iter_mut().collect_vec(),
                        &removal_record,
                    );

                    mutator_set_accumulator.remove(&removal_record);
                }

                block
                    .mutator_set_update(network)
                    .unwrap()
                    .apply_to_accumulator(&mut test_msa)
                    .unwrap();
                assert_eq!(mutator_set_accumulator, test_msa);
            }
            branch
        }

        /// Create an arbitrary number of branches with given starting blocks.
        ///
        /// This function produces the branches in parallel, using tokio.
        pub(crate) async fn make_branches<const N: usize>(
            network: Network,
            first_blocks: [&Block; N],
            branch_lengths: [usize; N],
            coinbase_recipient: &GenerationSpendingKey,
        ) -> [Vec<Block>; N] {
            let mut rng = rand::rng();
            let all_branches = Arc::new(tokio::sync::Mutex::new([const { None }; N]));
            let mut handles = vec![];

            // for every branch, spawn a new task to produce it
            for (i, (first_block, branch_length)) in
                first_blocks.into_iter().zip(branch_lengths).enumerate()
            {
                let seed: [u8; 32] = rng.random();
                let first_block = first_block.clone();
                let coinbase_recipient = *coinbase_recipient;
                let all_branches = all_branches.clone();
                handles.push(tokio::spawn(async move {
                    let branch = make_one_branch(
                        network,
                        &first_block,
                        branch_length,
                        &coinbase_recipient,
                        seed,
                    );

                    all_branches.lock().await[i] = Some(branch);
                }));
            }

            // do not continue unless all tasks spawned above are finished
            let _results = future::join_all(handles).await;

            let all_branches = all_branches.lock().await.clone();
            all_branches.map(std::option::Option::unwrap)
        }
    }

    mod handshake {

        use super::*;

        #[apply(shared_tokio_runtime)]
        async fn generating_own_handshake_doesnt_crash() {
            mock_genesis_global_state(
                2,
                WalletEntropy::devnet_wallet(),
                cli_args::Args::default_with_network(Network::Main),
            )
            .await
            .lock_guard()
            .await
            .get_own_handshakedata();
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn handshakes_listen_port_is_some_when_max_peers_is_default() {
            let network = Network::Main;
            let bob = mock_genesis_global_state(
                2,
                WalletEntropy::devnet_wallet(),
                cli_args::Args::default_with_network(network),
            )
            .await;

            let handshake_data = bob
                .global_state_lock
                .lock_guard()
                .await
                .get_own_handshakedata();
            assert!(handshake_data.listen_port.is_some());
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn handshakes_listen_port_is_none_when_max_peers_is_zero() {
            let network = Network::Main;
            let mut bob = mock_genesis_global_state(
                2,
                WalletEntropy::devnet_wallet(),
                cli_args::Args::default_with_network(network),
            )
            .await;
            let no_incoming_connections = cli_args::Args {
                max_num_peers: 0,
                ..Default::default()
            };
            bob.set_cli(no_incoming_connections).await;

            let handshake_data = bob
                .global_state_lock
                .lock_guard()
                .await
                .get_own_handshakedata();
            assert!(handshake_data.listen_port.is_none());
        }
    }

    mod set_tip {
        use super::*;

        #[apply(shared_tokio_runtime)]
        async fn set_new_tip_clears_block_proposal_related_data() {
            let network = Network::Main;
            let mut bob = mock_genesis_global_state(
                2,
                WalletEntropy::devnet_wallet(),
                cli_args::Args::default_with_network(network),
            )
            .await;
            let mut bob = bob.global_state_lock.lock_guard_mut().await;
            let block1 = invalid_empty_block(&Block::genesis(network), network);

            bob.mining_state.block_proposal = BlockProposal::ForeignComposition(block1.clone());
            bob.mining_state
                .exported_block_proposals
                .insert(random(), block1.clone());

            bob.set_new_tip(block1).await.unwrap();
            assert!(
                bob.mining_state.block_proposal.is_none(),
                "block proposal must be reset after setting new tip."
            );
            assert!(
                bob.mining_state.exported_block_proposals.is_empty(),
                "Set of exported block proposals must be empty after registering new block"
            );
        }

        #[apply(shared_tokio_runtime)]
        async fn recovery_succeeds_after_flushing_a_mutator_set_that_is_ahead_of_the_tip() {
            let network = Network::Main;
            let mut alice = mock_genesis_global_state(
                2,
                WalletEntropy::devnet_wallet(),
                cli_args::Args::default_with_network(network),
            )
            .await;
            let mut alice = alice.lock_guard_mut().await;
            let block1 = invalid_empty_block(&Block::genesis(network), network);
            alice.set_new_tip(block1.clone()).await.unwrap();

            // Update the mutator set to block 2 and leave block 1 as the tip,
            // as a tip update does when it is interrupted.
            let block2 = invalid_empty_block(&block1, network);
            let block1_mutator_set = block1.mutator_set_accumulator_after().unwrap();
            let block2_mutator_set = block2.mutator_set_accumulator_after().unwrap();
            assert_ne!(block1_mutator_set.hash(), block2_mutator_set.hash());
            let archival_state = alice.chain.archival_state_mut();
            archival_state.write_block_not_tip(&block2).await.unwrap();
            archival_state.update_mutator_set(&block2).await.unwrap();

            alice.flush_databases().await.unwrap();
            alice.chain.archival_state_mut().recover().await.unwrap();

            let archival_mutator_set = &alice.chain.archival_state().archival_mutator_set;
            assert_eq!(block1.hash(), archival_mutator_set.get_sync_label());
            assert_eq!(
                block1_mutator_set.hash(),
                archival_mutator_set.ams().hash().await
            );
        }
    }

    #[apply(shared_tokio_runtime)]
    async fn can_use_set_new_tip_to_reset_to_genesis() {
        let network = Network::Main;
        let mut alice = mock_genesis_global_state(
            2,
            WalletEntropy::devnet_wallet(),
            cli_args::Args::default_with_network(network),
        )
        .await;
        let mut alice = alice.lock_guard_mut().await;
        assert!(alice.chain.tip().header().height.is_genesis());

        let genesis = Block::genesis(network);
        let block1 = invalid_empty_block(&genesis, network);

        alice.set_new_tip(block1.clone()).await.unwrap();
        assert!(!alice.chain.tip().header().height.is_genesis());
        assert!(alice
            .chain
            .archival_state()
            .get_tip_parent()
            .await
            .is_some());

        alice.set_new_tip(genesis.clone()).await.unwrap();
        assert!(alice
            .chain
            .archival_state()
            .get_tip_parent()
            .await
            .is_none());
        assert!(alice.chain.tip().header().height.is_genesis());

        alice.set_new_tip(block1.clone()).await.unwrap();
        assert!(alice
            .chain
            .tip()
            .header()
            .height
            .previous()
            .unwrap()
            .is_genesis());
        assert!(alice
            .chain
            .archival_state()
            .get_tip_parent()
            .await
            .is_some());
    }

    #[apply(shared_tokio_runtime)]
    async fn dont_register_premine_amount_twice() {
        let network = Network::Main;
        let mut alice = mock_genesis_global_state(
            2,
            WalletEntropy::devnet_wallet(),
            cli_args::Args::default_with_network(network),
        )
        .await;
        let mut alice_gsl = alice.lock_guard_mut().await;

        assert_eq!(
            1,
            alice_gsl.get_wallet_status_for_tip().await.num_elements()
        );

        let genesis = Block::genesis(network);
        alice_gsl
            .set_tip_to_stored_block(genesis.hash())
            .await
            .unwrap();
        assert_eq!(
            1,
            alice_gsl.get_wallet_status_for_tip().await.num_elements()
        );
    }

    #[traced_test]
    #[apply(shared_tokio_runtime)]
    async fn test_set_tip_to_stored_block() {
        let network = Network::Main;
        let mut rng = StdRng::seed_from_u64(43579293874);
        let mut alice = mock_genesis_global_state(
            2,
            WalletEntropy::devnet_wallet(),
            cli_args::Args::default_with_network(network),
        )
        .await;

        let mut alice_gsl = alice.lock_guard_mut().await;
        let alice_key = alice_gsl
            .wallet_state
            .wallet_entropy
            .nth_generation_spending_key(0);
        let bob_secret = WalletEntropy::new_random();
        let bob_key = bob_secret.nth_generation_spending_key(0);

        // alice mines 3 blocks
        let genesis = Block::genesis(network);
        let mut current_block = genesis.clone();
        for _ in 0..3 {
            let (block, alice_composer_expected_utxos) =
                make_mock_block(&current_block, None, alice_key, rng.random(), network);
            alice_gsl
                .wallet_state
                .add_expected_utxos(alice_composer_expected_utxos)
                .await;
            alice_gsl.set_new_tip(block.clone()).await.unwrap();
            current_block = block;
        }

        const LIQUID_BLOCK_SUBSIDY: NativeCurrencyAmount = NativeCurrencyAmount::coins(64);
        let wallet_status_1 = alice_gsl.get_wallet_status_for_tip().await;
        let timestamp_1 = current_block.header().timestamp;
        assert_eq!(
            wallet_status_1.confirmed_available_balance(current_block.header().height, timestamp_1),
            LIQUID_BLOCK_SUBSIDY.scalar_mul(3)
        );

        // prepare two branches with 3*|a| = |b|. None of these blocks affect
        // Alice's balance.
        let branch_length = 60;
        let [mut a_blocks, mut b_blocks] = helper::make_branches(
            network,
            [&current_block, &current_block],
            [branch_length / 3, branch_length],
            &bob_key,
        )
        .await;

        // apply branch 'a'
        for block in &a_blocks {
            alice_gsl.set_new_tip(block.clone()).await.unwrap();
        }
        current_block = a_blocks.last().unwrap().clone();
        let wallet_status_2 = alice_gsl.get_wallet_status_for_tip().await;
        let timestamp_2 = current_block.header().timestamp;
        let alice_balance_2 =
            wallet_status_2.confirmed_available_balance(current_block.header().height, timestamp_2);
        let expected_balance_2 = LIQUID_BLOCK_SUBSIDY.scalar_mul(3);
        assert_eq!(
            expected_balance_2, alice_balance_2,
            "wallet balance: {alice_balance_2}\nexpected: {expected_balance_2}",
        );

        // initiate transaction to rando, sending 10 NPT.
        let rando = GenerationReceivingAddress::derive_from_seed(rng.random());
        drop(alice_gsl); // drop lock to free up api
        let tx_a = send_coins(
            &mut alice,
            vec![(rando.into(), NativeCurrencyAmount::coins(10))],
            timestamp_2,
        )
        .await;
        alice_gsl = alice.lock_guard_mut().await; //re-acquire lock
        let block_middle_of_a = invalid_block_with_transaction(&current_block, tx_a);
        a_blocks.push(block_middle_of_a.clone());
        current_block = block_middle_of_a;
        alice_gsl.set_new_tip(current_block.clone()).await.unwrap();

        let wallet_status_3 = alice_gsl.get_wallet_status_for_tip().await;
        let timestamp_3 = current_block.header().timestamp;
        let wallet_balance_3 =
            wallet_status_3.confirmed_available_balance(current_block.header().height, timestamp_3);
        let expected_branch_a_liquid_balance = (LIQUID_BLOCK_SUBSIDY.scalar_mul(3))
            .checked_sub(&NativeCurrencyAmount::coins(10))
            .unwrap();
        assert_eq!(
            expected_branch_a_liquid_balance, wallet_balance_3,
            "wallet balance: {wallet_balance_3}\nexpected balance: {expected_branch_a_liquid_balance}"
        );

        // continue for a while, with blocks not affecting Alice's balance.
        let more_a_blocks = helper::make_one_branch(
            network,
            &current_block,
            2 * branch_length / 3,
            &bob_key,
            rng.random(),
        );
        for block in more_a_blocks {
            alice_gsl.set_new_tip(block.clone()).await.unwrap();
            a_blocks.push(block);
        }
        current_block = a_blocks.last().unwrap().clone();

        let wallet_status_4 = alice_gsl.get_wallet_status_for_tip().await;
        let timestamp_4 = current_block.header().timestamp;
        assert_eq!(
            expected_branch_a_liquid_balance,
            wallet_status_4.confirmed_available_balance(current_block.header().height, timestamp_4)
        );

        // Reorganize: apply all of branch 'b', invalidating branch a, and
        // its 10 NPT expenditure from Alice's wallet.
        for block in &b_blocks {
            alice_gsl.set_new_tip(block.clone()).await.unwrap();
        }
        current_block = b_blocks.last().unwrap().clone();

        let wallet_status_5 = alice_gsl.get_wallet_status_for_tip().await;
        println!(
            "wallet_status_5: {}",
            WalletStatusExportFormat::Table.export(&wallet_status_5)
        );
        let timestamp_5 = current_block.header().timestamp;
        let wallet_balance_5 =
            wallet_status_5.confirmed_available_balance(current_block.header().height, timestamp_5);
        assert_eq!(
            wallet_balance_5,
            LIQUID_BLOCK_SUBSIDY.scalar_mul(3),
            "wallet balance: {wallet_balance_5}"
        );

        // make transaction, sending 5 NPT from Alice
        drop(alice_gsl); // drop lock to free up api
        let tx_b = send_coins(
            &mut alice,
            vec![(rando.into(), NativeCurrencyAmount::coins(5))],
            timestamp_5,
        )
        .await;
        alice_gsl = alice.lock_guard_mut().await; //re-acquire lock
        let block_end_of_b = invalid_block_with_transaction(&current_block, tx_b);
        b_blocks.push(block_end_of_b.clone());
        current_block = block_end_of_b;
        alice_gsl.set_new_tip(current_block.clone()).await.unwrap();

        let wallet_status_6 = alice_gsl.get_wallet_status_for_tip().await;
        let timestamp_6 = current_block.header().timestamp;
        assert_eq!(
            wallet_status_6.confirmed_available_balance(current_block.header().height, timestamp_6),
            (LIQUID_BLOCK_SUBSIDY.scalar_mul(3))
                .checked_sub(&NativeCurrencyAmount::coins(5))
                .unwrap()
        );

        // set tip to half-way in branch 'a' and verify balance
        current_block = a_blocks[branch_length / 2].clone();
        alice_gsl
            .set_tip_to_stored_block(current_block.hash())
            .await
            .unwrap();
        println!(
            "Setting tip to: {} / {}",
            current_block.header().height,
            current_block.hash()
        );

        assert_eq!(alice_gsl.chain.tip().hash(), current_block.hash());

        let wallet_status_7 = alice_gsl.get_wallet_status_for_tip().await;
        println!(
            "wallet_status_7: {}",
            WalletStatusExportFormat::Table.export(&wallet_status_7)
        );

        println!(
            "Current tip: {} / {}",
            alice_gsl.chain.tip().header().height,
            alice_gsl.chain.tip().hash()
        );
        let timestamp_7 = current_block.header().timestamp;
        println!("timestamp_7: {}", timestamp_7.standard_format());
        let wallet_balance_7 =
            wallet_status_7.confirmed_available_balance(current_block.header().height, timestamp_7);
        assert_eq!(
            expected_branch_a_liquid_balance, wallet_balance_7,
            "wallet balance: {wallet_balance_7}.\nExpected: {expected_branch_a_liquid_balance}"
        );

        // Can set tip to genesis
        let premine_amount = NativeCurrencyAmount::coins(20);
        alice_gsl
            .set_tip_to_stored_block(genesis.hash())
            .await
            .unwrap();
        let wallet_status_8 = alice_gsl.get_wallet_status_for_tip().await;
        let timestamp_8 = genesis.header().timestamp;
        assert!(wallet_status_8
            .confirmed_available_balance(genesis.header().height, timestamp_8)
            .is_zero(),);
        assert_eq!(
            premine_amount,
            wallet_status_8.confirmed_total_balance(genesis.header().height)
        );
        assert_eq!(alice_gsl.chain.tip().hash(), genesis.hash());

        // State updates work when tip is genesis
        let block_c_timestamp = genesis.header().timestamp + Timestamp::seconds(556);
        let block_c = invalid_empty_block_with_timestamp(&genesis, block_c_timestamp, network);
        alice_gsl.set_new_tip(block_c.clone()).await.unwrap();
        assert_eq!(alice_gsl.chain.tip().hash(), block_c.hash());

        // Can set back and restore balance, with backwards walk (from c to a)
        alice_gsl
            .set_tip_to_stored_block(current_block.hash())
            .await
            .unwrap();
        let wallet_status_9 = alice_gsl.get_wallet_status_for_tip().await;
        let timestamp_9 = current_block.header().timestamp;
        assert_eq!(
            expected_branch_a_liquid_balance,
            wallet_status_9.confirmed_available_balance(current_block.header().height, timestamp_9)
        );

        let expected_branch_a_total_balance = (LIQUID_BLOCK_SUBSIDY.scalar_mul(6))
            .checked_sub(&NativeCurrencyAmount::coins(10))
            .unwrap()
            + premine_amount;
        assert_eq!(
            expected_branch_a_total_balance,
            wallet_status_9.confirmed_total_balance(current_block.header().height)
        );

        // Set tip to genesis again, then to target some place on the a-chain.
        alice_gsl
            .set_tip_to_stored_block(genesis.hash())
            .await
            .unwrap();

        a_blocks.shuffle(&mut rng);
        for block in a_blocks {
            alice_gsl
                .set_tip_to_stored_block(block.hash())
                .await
                .unwrap();
            assert_eq!(
                expected_branch_a_total_balance,
                wallet_status_9.confirmed_total_balance(current_block.header().height)
            );
            assert_eq!(
                expected_branch_a_liquid_balance,
                wallet_status_9
                    .confirmed_available_balance(current_block.header().height, timestamp_9)
            );
        }
    }

    #[traced_test]
    #[apply(shared_tokio_runtime)]
    async fn premine_recipient_cannot_spend_premine_before_and_can_after_release_date() {
        let network = Network::Testnet(42);
        let mut rng = StdRng::seed_from_u64(u64::from_str_radix("3014221", 6).unwrap());

        let alice = WalletEntropy::new_pseudorandom(rng.random());
        let bob = mock_genesis_global_state(
            2,
            WalletEntropy::devnet_wallet(),
            cli_args::Args::default_with_network(network),
        )
        .await;

        let bob_spending_key = bob
            .lock_guard()
            .await
            .wallet_state
            .wallet_entropy
            .nth_generation_spending_key_for_tests(0);

        let alice_address = alice.nth_generation_spending_key_for_tests(0).to_address();
        let nine_money_output = TxOutput::offchain_native_currency(
            NativeCurrencyAmount::coins(9),
            rng.random(),
            alice_address.into(),
            false,
        );
        let tx_outputs: TxOutputList = vec![nine_money_output].into();

        // two days before release date, we should not be able to create the transaction.
        // August 11, 2025, noon UTC.
        let premine_release_data = Timestamp(bfe!(1754913600000u64));
        let two_days = Timestamp::days(2);
        let config = TxCreationConfig::default()
            .recover_change_off_chain(bob_spending_key.into())
            .with_prover_capability(TxProvingCapability::ProofCollection);
        let block_height = BlockHeight::genesis();
        let consensus_rule_set = ConsensusRuleSet::infer_from(network, block_height);
        assert!(bob
            .api()
            .tx_initiator_internal()
            .create_transaction(
                tx_outputs.clone(),
                NativeCurrencyAmount::coins(1),
                premine_release_data - two_days,
                config.clone(),
                consensus_rule_set,
            )
            .await
            .is_err());

        // two days though, we should be
        let tx = bob
            .api()
            .tx_initiator_internal()
            .create_transaction(
                tx_outputs,
                NativeCurrencyAmount::coins(1),
                premine_release_data + two_days,
                config.clone(),
                consensus_rule_set,
            )
            .await
            .unwrap()
            .transaction;
        assert!(tx.is_valid(network, consensus_rule_set).await);

        assert_eq!(
            2,
            tx.kernel.outputs.len(),
            "tx must have a send output and a change output"
        );
        assert_eq!(
            1,
            tx.kernel.inputs.len(),
            "tx must have exactly one input, a genesis UTXO"
        );

        // Test with a transaction with three outputs and one (premine) input
        let mut output_utxos = vec![];
        for i in 2..5 {
            let that_much_money: NativeCurrencyAmount = NativeCurrencyAmount::coins(i);
            let output_utxo = TxOutput::offchain_native_currency(
                that_much_money,
                rng.random(),
                alice_address.into(),
                false,
            );
            output_utxos.push(output_utxo);
        }

        let new_tx = bob
            .api()
            .tx_initiator_internal()
            .create_transaction(
                output_utxos.into(),
                NativeCurrencyAmount::coins(1),
                premine_release_data + two_days,
                config,
                consensus_rule_set,
            )
            .await
            .unwrap()
            .transaction;
        assert!(new_tx.is_valid(network, consensus_rule_set).await);
        assert_eq!(
            4,
            new_tx.kernel.outputs.len(),
            "tx must have three send outputs and a change output"
        );
        assert_eq!(
            1,
            new_tx.kernel.inputs.len(),
            "tx must have exactly one input, a genesis UTXO"
        );
    }

    mod without_block_history {
        use neptune_archive::archival_state::ArchivalState;
        use neptune_mempool::recent_mutator_sets::MAX_NUM_ANCESTORS;
        use neptune_primitives::data_directory::DataDirectory;
        use neptune_wallet::mock_block::block_with_num_puts;

        use super::*;
        use crate::state::wallet::wallet_configuration::WalletConfiguration;
        use crate::tests::shared::files::unit_test_data_directory;

        const NETWORK: Network = Network::Main;

        /// A light node with the premine wallet, on the given data directory.
        async fn node_on(data_dir: &DataDirectory) -> GlobalState {
            node_of_type_on(NodeType::Light, data_dir).await
        }

        async fn node_of_type_on(node_type: NodeType, data_dir: &DataDirectory) -> GlobalState {
            let mut cli = cli_args::Args {
                node_type,
                ..cli_args::Args::default_with_network(NETWORK)
            };
            cli.second_parse().unwrap();
            let genesis = Block::genesis(NETWORK);
            let configuration = WalletConfiguration::new(data_dir).absorb_options(&cli);
            let wallet_state =
                WalletState::try_new(configuration, WalletEntropy::devnet_wallet(), &genesis)
                    .await
                    .unwrap();

            GlobalState::try_new_with_wallet_state(data_dir.clone(), genesis, cli, wallet_state)
                .await
                .unwrap()
        }

        /// A chain of the given number of blocks on top of the genesis block,
        /// which is the first element.
        fn chain(num_blocks: usize) -> Vec<Block> {
            let mut chain = vec![Block::genesis(NETWORK)];
            for _ in 0..num_blocks {
                chain.push(block_with_num_puts(NETWORK, chain.last().unwrap(), 2, 3));
            }

            chain
        }

        /// Let the node receive the archival mutator set after the last block
        /// of the chain.
        async fn receive_mutator_set(node: &GlobalState, chain: &[Block]) {
            let mut server = node_on(&unit_test_data_directory(NETWORK).unwrap()).await;
            for block in &chain[1..] {
                server.set_new_tip(block.clone()).await.unwrap();
            }

            let tip = chain.last().unwrap();
            let (path, len) = server
                .chain
                .archival_state()
                .snapshot_mutator_set(tip.hash())
                .await
                .unwrap()
                .unwrap();
            let stream = ArchivalState::read_stream_frame(&path, 0, len as usize)
                .await
                .unwrap();
            let archival_state = node.chain.archival_state();
            archival_state
                .receive_mutator_set_frame(tip.hash(), 0, &stream)
                .await
                .unwrap();
            let is_valid = ArchivalState::validate_received_mutator_set(
                archival_state.data_dir(),
                tip.hash(),
                tip.mutator_set_accumulator_after().unwrap(),
            )
            .await
            .unwrap();
            assert!(is_valid);
        }

        /// A node that adopted the last block of the chain as its tip, and
        /// its data directory.
        async fn adopter_of(chain: &[Block]) -> (GlobalState, DataDirectory) {
            let data_dir = unit_test_data_directory(NETWORK).unwrap();
            let mut node = node_on(&data_dir).await;
            receive_mutator_set(&node, chain).await;
            let [.., parent, tip] = chain else {
                panic!("Chain must hold a block on top of genesis");
            };
            node.adopt_tip(
                tip.clone(),
                &parent.mutator_set_accumulator_after().unwrap(),
            )
            .await
            .unwrap();

            (node, data_dir)
        }

        /// Assert that the block is the node's tip in every part of the
        /// state, and that the block is not in the block storage.
        async fn assert_tip_without_block_history(node: &GlobalState, tip: &Block) {
            assert_eq!(tip.hash(), node.chain.tip_hash());
            assert_eq!(
                tip.mutator_set_accumulator_after().unwrap().hash(),
                node.chain.tip_mutator_set_after().hash()
            );

            let archival_state = node.chain.archival_state();
            let archival_mutator_set = &archival_state.archival_mutator_set;
            assert_eq!(tip.hash(), archival_mutator_set.get_sync_label());
            assert_eq!(
                tip.mutator_set_accumulator_after().unwrap().hash(),
                archival_mutator_set.ams().hash().await
            );
            assert!(archival_state
                .get_block(tip.hash())
                .await
                .unwrap()
                .is_none());
            assert!(archival_state.get_tip().await.header().height.is_genesis());

            assert_eq!(tip.hash(), node.mempool.tip_digest());
            assert_eq!(tip.hash(), node.wallet_state.wallet_db.get_sync_label());
        }

        async fn stored_tip(data_dir: &DataDirectory) -> Option<Digest> {
            ArchivalState::read_tip_file(data_dir)
                .await
                .unwrap()
                .map(|tip| tip.hash())
        }

        #[apply(shared_tokio_runtime)]
        async fn adopted_block_is_tip_without_being_in_block_storage() {
            let chain = chain(3);
            let (node, data_dir) = adopter_of(&chain).await;
            assert_tip_without_block_history(&node, &chain[3]).await;
            assert_eq!(Some(chain[3].hash()), stored_tip(&data_dir).await);
        }

        #[apply(shared_tokio_runtime)]
        async fn block_is_not_adopted_unless_mutator_set_is_the_one_after_it() {
            let chain = chain(3);
            let data_dir = unit_test_data_directory(NETWORK).unwrap();
            let mut node = node_on(&data_dir).await;
            receive_mutator_set(&node, &chain[..=2]).await;

            let parent_mutator_set = chain[2].mutator_set_accumulator_after().unwrap();
            assert!(node
                .adopt_tip(chain[3].clone(), &parent_mutator_set)
                .await
                .is_err());
            assert!(node.chain.tip().header().height.is_genesis());
            assert_eq!(Some(chain[0].hash()), stored_tip(&data_dir).await);
            let archival_mutator_set = &node.chain.archival_state().archival_mutator_set;
            assert_eq!(chain[0].hash(), archival_mutator_set.get_sync_label());
        }

        #[apply(shared_tokio_runtime)]
        async fn only_a_light_node_at_genesis_searches_for_a_tip() {
            let archival_dir = unit_test_data_directory(NETWORK).unwrap();
            let archival = node_of_type_on(NodeType::Archival, &archival_dir).await;
            assert!(archival.net.tip_search.is_none());

            let data_dir = unit_test_data_directory(NETWORK).unwrap();
            {
                let mut light = node_on(&data_dir).await;
                assert!(light.net.tip_search.is_some());
                light.set_new_tip(chain(1)[1].clone()).await.unwrap();
                light.flush_databases().await.unwrap();
            }

            let restarted = node_on(&data_dir).await;
            assert!(!restarted.chain.tip().header().height.is_genesis());
            assert!(restarted.net.tip_search.is_none());
        }

        #[apply(shared_tokio_runtime)]
        async fn only_the_block_chosen_by_the_search_is_adopted_and_ends_the_search() {
            use libp2p::PeerId;
            use neptune_primitives::difficulty_control::ProofOfWork;

            use crate::state::tip_search::TipCandidate;

            let chain = chain(3);
            let mut node = node_on(&unit_test_data_directory(NETWORK).unwrap()).await;
            node.net.tip_search = None;
            receive_mutator_set(&node, &chain).await;
            let tip_hash = chain[3].hash();
            assert!(!node.adopt_tip_chosen_by_search(tip_hash).await.unwrap());

            // Two peers are required, so the first offer chooses nothing.
            let mut tip_search = TipSearch::new(2);
            for is_chosen in [false, true] {
                let candidate = TipCandidate {
                    block: chain[3].clone(),
                    parent_accumulator: chain[2].mutator_set_accumulator_after().unwrap(),
                    work_since_activation: ProofOfWork::zero(),
                };
                let chosen = tip_search.offer(PeerId::random(), candidate);
                assert_eq!(is_chosen, chosen.is_some());
                node.net.tip_search = Some(tip_search.clone());

                let other = chain[2].hash();
                assert!(!node.adopt_tip_chosen_by_search(other).await.unwrap());
                assert!(node.chain.tip_height().is_genesis());
                assert!(node.net.tip_search.is_some());

                let is_adopted = node.adopt_tip_chosen_by_search(tip_hash).await.unwrap();
                assert_eq!(is_chosen, is_adopted);
                assert_eq!(is_chosen, node.net.tip_search.is_none());
            }
            assert_tip_without_block_history(&node, &chain[3]).await;
        }

        #[apply(shared_tokio_runtime)]
        async fn chosen_block_without_more_work_than_own_tip_is_not_adopted() {
            use libp2p::PeerId;
            use neptune_primitives::difficulty_control::ProofOfWork;

            use crate::state::tip_search::TipCandidate;

            // The node follows the chain to or beyond the block it searches for.
            let chain = chain(3);
            for own_height in [2, 3] {
                let mut node = node_on(&unit_test_data_directory(NETWORK).unwrap()).await;
                let mut tip_search = TipSearch::new(1);
                let candidate = TipCandidate {
                    block: chain[2].clone(),
                    parent_accumulator: chain[1].mutator_set_accumulator_after().unwrap(),
                    work_since_activation: ProofOfWork::zero(),
                };
                tip_search.offer(PeerId::random(), candidate).unwrap();
                node.net.tip_search = Some(tip_search);
                for block in &chain[1..=own_height] {
                    node.set_new_tip(block.clone()).await.unwrap();
                }
                receive_mutator_set(&node, &chain[..=2]).await;

                let is_adopted = node.adopt_tip_chosen_by_search(chain[2].hash()).await;
                assert!(!is_adopted.unwrap());
                assert_eq!(chain[own_height].hash(), node.chain.tip_hash());
                assert!(node.net.tip_search.is_none());
            }
        }

        #[apply(shared_tokio_runtime)]
        async fn adoption_empties_mempool_and_clears_block_proposal() {
            let chain = chain(2);
            let data_dir = unit_test_data_directory(NETWORK).unwrap();
            let mut node = node_on(&data_dir).await;
            node.mining_state.block_proposal =
                BlockProposal::foreign_proposal(invalid_empty_block(&chain[0], NETWORK));
            receive_mutator_set(&node, &chain).await;
            node.adopt_tip(
                chain[2].clone(),
                &chain[1].mutator_set_accumulator_after().unwrap(),
            )
            .await
            .unwrap();

            assert!(node.mempool.is_empty());
            assert!(node.mining_state.block_proposal.is_none());
        }

        #[apply(shared_tokio_runtime)]
        async fn new_tips_are_followed_without_being_stored() {
            let chain = chain(5);
            let (mut node, data_dir) = adopter_of(&chain[..=2]).await;
            for block in &chain[3..] {
                node.set_new_tip(block.clone()).await.unwrap();
                assert_tip_without_block_history(&node, block).await;
                assert_eq!(Some(block.hash()), stored_tip(&data_dir).await);
            }
        }

        #[apply(shared_tokio_runtime)]
        async fn reorganizations_among_recent_tips_are_followed() {
            // The node adopts block 1 and follows the chain. Then forks replace
            // any number of the last blocks, up to the limit.
            let chain = chain(1 + MAX_NUM_ANCESTORS);
            for fork_parent in 1..=MAX_NUM_ANCESTORS {
                let (mut node, data_dir) = adopter_of(&chain[..=1]).await;
                for block in &chain[2..] {
                    node.set_new_tip(block.clone()).await.unwrap();
                }

                let fork = block_with_num_puts(NETWORK, &chain[fork_parent], 2, 3);
                node.set_new_tip(fork.clone()).await.unwrap();
                assert_tip_without_block_history(&node, &fork).await;
                assert_eq!(Some(fork.hash()), stored_tip(&data_dir).await);

                // The fork can be built on.
                let child = block_with_num_puts(NETWORK, &fork, 2, 3);
                node.set_new_tip(child.clone()).await.unwrap();
                assert_tip_without_block_history(&node, &child).await;
            }
        }

        #[apply(shared_tokio_runtime)]
        async fn reorganizations_are_followed_after_restart() {
            let chain = chain(1 + MAX_NUM_ANCESTORS);
            for fork_parent in 1..=MAX_NUM_ANCESTORS {
                let data_dir = {
                    let (mut node, data_dir) = adopter_of(&chain[..=1]).await;
                    for block in &chain[2..] {
                        node.set_new_tip(block.clone()).await.unwrap();
                    }
                    node.flush_databases().await.unwrap();
                    node.store_recent_mutator_sets().await.unwrap();
                    data_dir
                };

                let mut restarted = node_on(&data_dir).await;
                let fork = block_with_num_puts(NETWORK, &chain[fork_parent], 2, 3);
                assert!(restarted.can_connect(&fork));
                restarted.set_new_tip(fork.clone()).await.unwrap();
                assert_tip_without_block_history(&restarted, &fork).await;
            }
        }

        #[apply(shared_tokio_runtime)]
        async fn stored_recent_mutator_sets_are_only_used_if_they_end_with_the_tip() {
            let chain = chain(3);
            let on_parent = block_with_num_puts(NETWORK, &chain[2], 2, 3);
            for content in ["of tip", "of parent", "undecodable", "missing"] {
                let data_dir = {
                    let (mut node, data_dir) = adopter_of(&chain[..=1]).await;
                    node.set_new_tip(chain[2].clone()).await.unwrap();
                    if content == "of parent" {
                        node.store_recent_mutator_sets().await.unwrap();
                    }
                    node.set_new_tip(chain[3].clone()).await.unwrap();
                    if content == "of tip" {
                        node.store_recent_mutator_sets().await.unwrap();
                    }
                    if content == "undecodable" {
                        let path = data_dir.recent_mutator_sets_file_path();
                        std::fs::write(path, [1, 2, 3]).unwrap();
                    }
                    node.flush_databases().await.unwrap();
                    data_dir
                };

                let restarted = node_on(&data_dir).await;
                assert_tip_without_block_history(&restarted, &chain[3]).await;
                assert_eq!(content == "of tip", restarted.can_connect(&on_parent));
            }
        }

        #[apply(shared_tokio_runtime)]
        async fn tip_whose_parent_is_not_a_recent_tip_is_refused_and_changes_nothing() {
            let chain = chain(3);
            let (mut node, data_dir) = adopter_of(&chain).await;

            // The parent of the adopted block is not known to the node.
            let sibling = block_with_num_puts(NETWORK, &chain[2], 2, 3);
            let unrelated = block_with_num_puts(NETWORK, &sibling, 2, 3);
            for refused in [sibling, unrelated, chain[0].clone()] {
                assert!(!node.can_connect(&refused));
                assert!(node.set_new_tip(refused).await.is_err());
                assert_tip_without_block_history(&node, &chain[3]).await;
                assert_eq!(Some(chain[3].hash()), stored_tip(&data_dir).await);
            }
        }

        #[apply(shared_tokio_runtime)]
        async fn node_restarts_from_the_tip_it_last_followed() {
            let chain = chain(4);
            let data_dir = {
                let (mut node, data_dir) = adopter_of(&chain[..=2]).await;
                node.set_new_tip(chain[3].clone()).await.unwrap();
                node.flush_databases().await.unwrap();
                data_dir
            };

            let mut restarted = node_on(&data_dir).await;
            assert_tip_without_block_history(&restarted, &chain[3]).await;

            // The restarted node follows the chain.
            restarted.set_new_tip(chain[4].clone()).await.unwrap();
            assert_tip_without_block_history(&restarted, &chain[4]).await;
        }

        #[apply(shared_tokio_runtime)]
        async fn light_node_starts_from_block_storage_if_stored_tip_cannot_be_recovered() {
            let chain = chain(3);
            let data_dir = {
                let (mut node, data_dir) = adopter_of(&chain[..=1]).await;
                node.flush_databases().await.unwrap();

                // Store a tip that is not the child of the block that the
                // mutator set is synced to.
                node.chain
                    .archival_state()
                    .write_tip_file(&chain[3])
                    .await
                    .unwrap();
                data_dir
            };

            let restarted = node_on(&data_dir).await;
            assert!(restarted.chain.tip().header().height.is_genesis());
            assert_eq!(Some(chain[0].hash()), stored_tip(&data_dir).await);
            let archival_mutator_set = &restarted.chain.archival_state().archival_mutator_set;
            assert_eq!(chain[0].hash(), archival_mutator_set.get_sync_label());
        }

        #[apply(shared_tokio_runtime)]
        async fn node_type_can_be_changed_at_every_restart() {
            let chain = chain(4);
            let data_dir = unit_test_data_directory(NETWORK).unwrap();

            // An archival node stores block 1.
            {
                let mut node = node_of_type_on(NodeType::Archival, &data_dir).await;
                node.set_new_tip(chain[1].clone()).await.unwrap();
                assert_eq!(None, stored_tip(&data_dir).await);
                node.flush_databases().await.unwrap();
            }

            // As a light node, it continues from block 1, follows block 2 and
            // adopts block 4. It stores none of them.
            {
                let mut light = node_on(&data_dir).await;
                assert_eq!(chain[1].hash(), light.chain.tip_hash());
                assert_eq!(Some(chain[1].hash()), stored_tip(&data_dir).await);
                assert_wallet_utxos(&light, 1, 0).await;
                light.set_new_tip(chain[2].clone()).await.unwrap();
                receive_mutator_set(&light, &chain).await;
                light
                    .adopt_tip(
                        chain[4].clone(),
                        &chain[3].mutator_set_accumulator_after().unwrap(),
                    )
                    .await
                    .unwrap();
                assert_wallet_utxos(&light, 1, 0).await;
                let stored_block = light.chain.archival_state().get_tip().await;
                assert_eq!(chain[1].hash(), stored_block.hash());
                light.flush_databases().await.unwrap();
            }

            // As an archival node, it continues from block 1 and stores the
            // blocks that it missed.
            let mut archival = node_of_type_on(NodeType::Archival, &data_dir).await;
            assert_eq!(chain[1].hash(), archival.chain.tip_hash());
            let stored_blocks = archival.chain.archival_state_mut();
            stored_blocks.recover().await.unwrap();
            stored_blocks.assert_consistent(&chain[1]).await;
            assert_wallet_utxos(&archival, 1, 0).await;
            for block in &chain[2..] {
                archival.set_new_tip(block.clone()).await.unwrap();
                let archival_state = archival.chain.archival_state();
                archival_state.assert_consistent(block).await;
            }
            assert_wallet_utxos(&archival, 1, 0).await;
        }

        #[apply(shared_tokio_runtime)]
        async fn light_node_continues_from_where_it_got_to_as_archival_node() {
            // The node adopts block 4 as a light node. As an archival node, it
            // then stores blocks up to any height before it is light again.
            let chain = chain(6);
            for num_stored in 0..=6 {
                let data_dir = {
                    let (mut light, data_dir) = adopter_of(&chain[..=4]).await;
                    light.flush_databases().await.unwrap();
                    data_dir
                };

                {
                    let mut archival = node_of_type_on(NodeType::Archival, &data_dir).await;
                    let stored_blocks = archival.chain.archival_state_mut();
                    stored_blocks.recover().await.unwrap();
                    for block in &chain[1..=num_stored] {
                        archival.set_new_tip(block.clone()).await.unwrap();
                    }
                    archival.flush_databases().await.unwrap();
                }

                // The tip that the light node stored is the child of block 3.
                let light_again = node_on(&data_dir).await;
                let expected_tip = &chain[if num_stored == 3 { 4 } else { num_stored }];
                assert_eq!(expected_tip.hash(), light_again.chain.tip_hash());
                assert_eq!(Some(expected_tip.hash()), stored_tip(&data_dir).await);
                let archival_state = light_again.chain.archival_state();
                assert_eq!(
                    expected_tip.mutator_set_accumulator_after().unwrap().hash(),
                    archival_state.archival_mutator_set.ams().hash().await
                );
                assert_wallet_utxos(&light_again, 1, 0).await;
            }
        }

        #[apply(shared_tokio_runtime)]
        async fn archival_node_does_not_adopt_a_tip() {
            use libp2p::PeerId;
            use neptune_primitives::difficulty_control::ProofOfWork;

            use crate::state::tip_search::TipCandidate;

            let chain = chain(2);
            let data_dir = unit_test_data_directory(NETWORK).unwrap();
            let mut node = node_of_type_on(NodeType::Archival, &data_dir).await;
            receive_mutator_set(&node, &chain).await;
            let candidate = TipCandidate {
                block: chain[2].clone(),
                parent_accumulator: chain[1].mutator_set_accumulator_after().unwrap(),
                work_since_activation: ProofOfWork::zero(),
            };
            let mut tip_search = TipSearch::new(1);
            assert!(tip_search.offer(PeerId::random(), candidate).is_some());
            node.net.tip_search = Some(tip_search);

            let tip_hash = chain[2].hash();
            assert!(!node.adopt_tip_chosen_by_search(tip_hash).await.unwrap());
            let archival_state = node.chain.archival_state();
            assert_eq!(chain[0].hash(), node.chain.tip_hash());
            assert_eq!(
                chain[0].hash(),
                archival_state.archival_mutator_set.get_sync_label()
            );
            assert_eq!(None, stored_tip(&data_dir).await);
        }

        /// Assert that the wallet has the given numbers of UTXOs that are
        /// unspent on the chain of the tip, and UTXOs that are not on it, and
        /// that the former have valid membership proofs.
        async fn assert_wallet_utxos(node: &GlobalState, num_unspent: usize, num_unsynced: usize) {
            let status = node.get_wallet_status_for_tip().await;
            assert_eq!(num_unspent, status.synced_unspent(None).count());
            assert_eq!(num_unsynced, status.num_unsynced());

            let validator = node.utxo_validator();
            let tip_mutator_set = node.chain.tip_mutator_set_after();
            let monitored_utxos = node.wallet_state.wallet_db.monitored_utxos();
            let mut num_valid_membership_proofs = 0;
            for monitored_utxo in monitored_utxos.get_all().await {
                let item = Tip5::hash(&monitored_utxo.utxo);
                let is_valid = validator
                    .fetch_ms_membership_proof(&monitored_utxo)
                    .await
                    .is_some_and(|proof| tip_mutator_set.verify(item, &proof));
                num_valid_membership_proofs += usize::from(is_valid);
            }
            assert_eq!(num_unspent, num_valid_membership_proofs);
        }

        #[apply(shared_tokio_runtime)]
        async fn wallet_utxo_from_before_adopted_block_stays_spendable() {
            let chain = chain(4);
            let (mut node, _) = adopter_of(&chain[..=2]).await;
            assert_wallet_utxos(&node, 1, 0).await;

            for block in &chain[3..] {
                node.set_new_tip(block.clone()).await.unwrap();
                assert_wallet_utxos(&node, 1, 0).await;
            }
        }

        async fn premine(node: &GlobalState) -> MonitoredUtxo {
            node.wallet_state
                .wallet_db
                .monitored_utxo_by_list_index(0)
                .await
        }

        /// A child of the node's tip that spends the wallet's premine UTXO.
        async fn block_spending_premine(node: &GlobalState) -> Block {
            let premine = premine(node).await;
            let membership_proof = node
                .utxo_validator()
                .fetch_ms_membership_proof(&premine)
                .await
                .unwrap();
            let removal_record = node
                .chain
                .tip_mutator_set_after()
                .drop(Tip5::hash(&premine.utxo), &membership_proof);
            let (block, _) = make_mock_block_with_inputs_and_outputs(
                node.chain.tip(),
                vec![removal_record],
                vec![],
                None,
                GenerationSpendingKey::derive_from_seed(random()),
                random(),
                NETWORK,
            );

            block
        }

        #[apply(shared_tokio_runtime)]
        async fn wallet_utxo_spent_before_adopted_block_is_spent() {
            let mut node = node_on(&unit_test_data_directory(NETWORK).unwrap()).await;
            let spending_block = block_spending_premine(&node).await;
            let tip = block_with_num_puts(NETWORK, &spending_block, 2, 3);
            let chain = [Block::genesis(NETWORK), spending_block, tip];
            receive_mutator_set(&node, &chain).await;
            node.adopt_tip(
                chain[2].clone(),
                &chain[1].mutator_set_accumulator_after().unwrap(),
            )
            .await
            .unwrap();

            // The wallet has not seen the block that spent the UTXO.
            assert_eq!(
                MonitoredUtxoSpentStatus::Unspent,
                premine(&node).await.spent
            );
            assert_wallet_utxos(&node, 0, 0).await;
            let status = node.get_wallet_status_for_tip().await;
            assert_eq!(1, status.synced_spent(None).count());
        }

        #[apply(shared_tokio_runtime)]
        async fn wallet_utxo_marked_as_spent_is_unspent_if_adopted_chain_does_not_spend_it() {
            let chain = chain(2);
            let mut node = node_on(&unit_test_data_directory(NETWORK).unwrap()).await;
            let wallet_db = &mut node.wallet_state.wallet_db;
            wallet_db
                .mark_mutxo_as_spent_known_block(0, random(), Timestamp::now(), 1u64.into())
                .await;
            receive_mutator_set(&node, &chain).await;
            node.adopt_tip(
                chain[2].clone(),
                &chain[1].mutator_set_accumulator_after().unwrap(),
            )
            .await
            .unwrap();
            assert_wallet_utxos(&node, 1, 0).await;
        }

        #[apply(shared_tokio_runtime)]
        async fn wallet_utxo_is_unspent_once_its_spend_is_reorganized_away() {
            // The spending block is the last, second last or third last block
            // that the fork replaces.
            let chain = chain(1);
            for num_blocks_after_spend in 0..=2 {
                let (mut node, _) = adopter_of(&chain).await;
                let spending_block = block_spending_premine(&node).await;
                let spending_height = spending_block.header().height;
                node.set_new_tip(spending_block).await.unwrap();
                for _ in 0..num_blocks_after_spend {
                    let block = block_with_num_puts(NETWORK, node.chain.tip(), 2, 3);
                    node.set_new_tip(block).await.unwrap();
                }
                assert_wallet_utxos(&node, 0, 0).await;
                let spent = premine(&node).await.spent;
                assert!(matches!(
                    spent,
                    MonitoredUtxoSpentStatus::SpentIn { block_height, .. }
                        if block_height == spending_height
                ));

                // The UTXO stays unspent when the reorganized blocks are no
                // longer among the recent ones.
                let fork = block_with_num_puts(NETWORK, &chain[1], 2, 3);
                node.set_new_tip(fork).await.unwrap();
                assert_wallet_utxos(&node, 1, 0).await;
                for _ in 0..5 {
                    let block = block_with_num_puts(NETWORK, node.chain.tip(), 2, 3);
                    node.set_new_tip(block).await.unwrap();
                    assert_wallet_utxos(&node, 1, 0).await;
                }

                // The fork can spend it again.
                let respending_block = block_spending_premine(&node).await;
                node.set_new_tip(respending_block).await.unwrap();
                assert_wallet_utxos(&node, 0, 0).await;
            }
        }

        #[apply(shared_tokio_runtime)]
        async fn wallet_utxo_spent_in_block_that_wallet_missed_in_a_crash_is_spent() {
            let (data_dir, spending_block) = {
                let (mut node, data_dir) = adopter_of(&chain(1)).await;
                node.flush_databases().await.unwrap();

                // Stop the node before the wallet is updated.
                let spending_block = block_spending_premine(&node).await;
                node.set_new_tip_without_block_history(&spending_block)
                    .await
                    .unwrap();
                (data_dir, spending_block)
            };

            let restarted = node_on(&data_dir).await;
            assert_eq!(spending_block.hash(), restarted.chain.tip_hash());
            assert_ne!(
                spending_block.hash(),
                restarted.wallet_state.wallet_db.get_sync_label()
            );
            assert_wallet_utxos(&restarted, 0, 0).await;
        }

        #[apply(shared_tokio_runtime)]
        async fn wallet_utxo_is_spendable_until_its_block_is_reorganized_away() {
            let chain = chain(2);
            let (mut node, _) = adopter_of(&chain).await;

            let key = node
                .wallet_state
                .wallet_entropy
                .nth_generation_spending_key_for_tests(0);
            let (mined, composer_utxos) = make_mock_block(&chain[2], None, key, random(), NETWORK);
            let num_mined_utxos = composer_utxos.len();
            assert_ne!(0, num_mined_utxos);
            node.wallet_state.add_expected_utxos(composer_utxos).await;
            node.set_new_tip(mined.clone()).await.unwrap();
            assert_wallet_utxos(&node, 1 + num_mined_utxos, 0).await;

            let child = block_with_num_puts(NETWORK, &mined, 2, 3);
            node.set_new_tip(child).await.unwrap();
            assert_wallet_utxos(&node, 1 + num_mined_utxos, 0).await;

            let fork = block_with_num_puts(NETWORK, &chain[2], 2, 3);
            node.set_new_tip(fork).await.unwrap();
            assert_wallet_utxos(&node, 1, num_mined_utxos).await;
        }
    }

    mod claim_utxo {
        use super::*;

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn foreign_lock_script_fails() {
            // Verify that UTXO must match that of the key decrypting the
            // off-chain notification.
            let network = Network::Main;
            let mut state = mock_genesis_global_state(
                2,
                WalletEntropy::new_random(),
                cli_args::Args::default_with_network(network),
            )
            .await;

            let own_address = state
                .lock_guard_mut()
                .await
                .wallet_state
                .next_unused_spending_key(KeyType::Generation)
                .await
                .to_address();

            let sender_randomness: Digest = random();
            let off_chain_notification = |utxo: Utxo| {
                let payload = UtxoNotificationPayload::new(utxo, sender_randomness);
                own_address.private_notification(payload, network)
            };

            let foreign_utxo = Utxo::new_native_currency(random(), NativeCurrencyAmount::coins(5));
            let foreign_utxo_result = state
                .lock_guard()
                .await
                .claim_utxo(off_chain_notification(foreign_utxo), None)
                .await;
            assert!(
                matches!(foreign_utxo_result, Err(ClaimError::ForeignLockScript)),
                "claiming a UTXO with a foreign lock script must fail"
            );

            let own_utxo = Utxo::new_native_currency(
                own_address.lock_script_hash(),
                NativeCurrencyAmount::coins(5),
            );
            let own_utxo_result = state
                .lock_guard()
                .await
                .claim_utxo(off_chain_notification(own_utxo), None)
                .await;
            assert!(
                own_utxo_result.is_ok_and(|claim_data| claim_data.is_some()),
                "claiming a UTXO with own lock script must succeed"
            );
        }
    }

    mod rescan_wallet {
        use strum::IntoEnumIterator;

        use super::*;
        use crate::tests::shared::blocks::block_with_outputs;
        use crate::tests::shared::blocks::invalid_empty_block1_with_guesser_fraction;

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn monitored_utxos_from_rescan_of_incoming_utxos() {
            /// Verify correct behavior of rescan for incoming UTXOs, both with
            /// and without maintenance of a UTXO index.
            async fn prop(with_utxo_index: bool) {
                let network = Network::Main;
                let cli_args = cli_args::Args {
                    network,
                    utxo_index: with_utxo_index,
                    ..Default::default()
                };

                let mut alice =
                    mock_genesis_global_state(0, WalletEntropy::devnet_wallet(), cli_args).await;
                let generation_key = alice
                    .lock_guard_mut()
                    .await
                    .wallet_state
                    .wallet_entropy
                    .nth_spending_key(KeyType::Generation, 102);
                let sym_key = alice
                    .lock_guard_mut()
                    .await
                    .wallet_state
                    .wallet_entropy
                    .nth_spending_key(KeyType::Symmetric, 103);
                let third_party_address =
                    GenerationReceivingAddress::derive_from_seed(Digest::default());
                alice
                    .lock_guard_mut()
                    .await
                    .wallet_state
                    .bump_derivation_index(KeyType::Generation, 104)
                    .await;
                alice
                    .lock_guard_mut()
                    .await
                    .wallet_state
                    .bump_derivation_index(KeyType::Symmetric, 104)
                    .await;

                // Create four blocks, where the two first has two outputs to
                // Alice, 3rd has one, and 4th has zero.
                let block1 = block_with_outputs(
                    &mut alice,
                    vec![(
                        generation_key.to_address(),
                        NativeCurrencyAmount::coins(10),
                        UtxoNotificationMedium::OnChain,
                    )],
                )
                .await;
                alice.set_new_tip(block1).await.unwrap();
                let block2 = block_with_outputs(
                    &mut alice,
                    vec![(
                        sym_key.to_address(),
                        NativeCurrencyAmount::coins(3),
                        UtxoNotificationMedium::OnChain,
                    )],
                )
                .await;
                alice.set_new_tip(block2).await.unwrap();
                let block3 = block_with_outputs(
                    &mut alice,
                    vec![(
                        third_party_address.into(),
                        NativeCurrencyAmount::coins(1),
                        UtxoNotificationMedium::OnChain,
                    )],
                )
                .await;
                alice.set_new_tip(block3).await.unwrap();
                let block4 = block_with_outputs(
                    &mut alice,
                    vec![(
                        third_party_address.into(),
                        NativeCurrencyAmount::coins(19),
                        UtxoNotificationMedium::OnChain,
                    )],
                )
                .await;
                alice.set_new_tip(block4).await.unwrap();

                let mut alice = alice.lock_guard_mut().await;

                let all_keys = alice
                    .wallet_state
                    .get_all_known_spending_keys()
                    .collect_vec();

                // Notice that all transactions include a change output. So txs
                // going to Alice adds two UTXOs to the wallet, and txs to a 3rd
                // party adds one UTXO. Alice is also premine receiver.
                let scan_range_to_num_expected_utxos = [
                    ((0, 0), 1),
                    ((0, 1), 3),
                    ((0, 2), 5),
                    ((0, 3), 6),
                    ((0, 4), 6),
                    ((1, 1), 2),
                    ((1, 2), 4),
                    ((1, 3), 5),
                    ((1, 4), 5),
                    ((2, 2), 2),
                    ((2, 3), 3),
                    ((2, 4), 3),
                    ((3, 3), 1),
                    ((3, 4), 1),
                    ((4, 4), 0),
                    ((0, 100), 6),
                ];
                for ((first, last), num_expected) in scan_range_to_num_expected_utxos {
                    // Clear databases, to verify rescanning works.
                    alice.wallet_state.wallet_db.clear_mutxos().await;

                    alice
                        .rescan_announced_incoming(all_keys.clone(), first.into(), last.into())
                        .await
                        .unwrap();
                    alice
                        .rescan_expected_incoming(first.into(), last.into())
                        .await;
                    assert_eq!(
                        num_expected,
                        alice.wallet_state.wallet_db.monitored_utxos().len().await,
                        "Expected {num_expected} after scanning range {first}..={last}"
                    );
                }
            }

            for with_utxo_index in [false, true] {
                prop(with_utxo_index).await;
            }
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn rescan_guesser_rewards() {
            let network = Network::Main;

            let cli_args = cli_args::Args {
                network,
                ..Default::default()
            };

            let mut alice =
                mock_genesis_global_state(0, WalletEntropy::new_random(), cli_args.clone()).await;
            let mut alice = alice.lock_guard_mut().await;
            let (alice_guesser_address, _) = alice.mining_rewards_address();

            let guesser_fraction = 1f64;
            let mut block1 =
                invalid_empty_block1_with_guesser_fraction(network, guesser_fraction).await;
            block1.set_header_guesser_data(alice_guesser_address.into());

            alice.set_new_tip(block1.clone()).await.unwrap();

            let balance_timestamp = alice.chain.tip().header().timestamp;
            let expected_balance = NativeCurrencyAmount::coins(64);

            assert_eq!(
                expected_balance,
                alice
                    .get_wallet_status_for_tip()
                    .await
                    .confirmed_available_balance(block1.header().height, balance_timestamp),
                "Must have liquide balance of 64 after successful guess"
            );

            alice.wallet_state.wallet_db.clear_mutxos().await;

            assert_eq!(
                NativeCurrencyAmount::zero(),
                alice
                    .get_wallet_status_for_tip()
                    .await
                    .confirmed_available_balance(block1.header().height, balance_timestamp),
                "Must have zero balance after clearing monitored UTXOs"
            );

            let known_guessers: HashMap<GuesserReceiverData, Digest> = alice
                .wallet_state
                .get_all_known_spending_keys()
                .map(|key| (key.guesser_receiver_data(), key.privacy_preimage()))
                .collect();
            alice
                .rescan_guesser_rewards(0u64.into(), 15u64.into(), &known_guessers)
                .await;
            alice
                .restore_monitored_utxos_from_archival_mutator_set()
                .await;
            assert_eq!(
                expected_balance,
                alice
                    .get_wallet_status_for_tip()
                    .await
                    .confirmed_available_balance(block1.header().height, balance_timestamp),
                "Must have liquid balance of 64 after rescan of guesser rewards"
            );
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn rescan_guesser_rewards_recovers_reward_locked_to_any_wallet_key() {
            let network = Network::Main;
            let cli_args = cli_args::Args {
                network,
                ..Default::default()
            };
            let mut alice =
                mock_genesis_global_state(0, WalletEntropy::new_random(), cli_args.clone()).await;
            let mut alice = alice.lock_guard_mut().await;

            // Guess the block with one of the wallet's keys that is *not* the
            // dedicated guesser-fee key, as happens with a custom mining address.
            for key_type in KeyType::iter() {
                let other_key = alice.wallet_state.next_unused_spending_key(key_type).await;

                let guesser_fraction = 1f64;
                let mut block1 =
                    invalid_empty_block1_with_guesser_fraction(network, guesser_fraction).await;
                block1.set_header_guesser_data(other_key.to_address().into());
                alice.set_new_tip(block1.clone()).await.unwrap();

                let balance_timestamp = alice.chain.tip().header().timestamp;
                let expected_balance = NativeCurrencyAmount::coins(64);

                alice.wallet_state.wallet_db.clear_mutxos().await;
                assert_eq!(
                    NativeCurrencyAmount::zero(),
                    alice
                        .get_wallet_status_for_tip()
                        .await
                        .confirmed_available_balance(block1.header().height, balance_timestamp),
                    "Must have zero balance after clearing monitored UTXOs"
                );

                let known_guessers: HashMap<GuesserReceiverData, Digest> = alice
                    .wallet_state
                    .get_all_known_spending_keys()
                    .map(|key| (key.guesser_receiver_data(), key.privacy_preimage()))
                    .collect();
                alice
                    .rescan_guesser_rewards(0u64.into(), 15u64.into(), &known_guessers)
                    .await;
                alice
                    .restore_monitored_utxos_from_archival_mutator_set()
                    .await;
                assert_eq!(
                    expected_balance,
                    alice
                        .get_wallet_status_for_tip()
                        .await
                        .confirmed_available_balance(block1.header().height, balance_timestamp),
                    "Rescan must recover a guesser reward locked to any wallet key"
                );
            }
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn wallet_history_from_rescan() {
            async fn prop(
                scan_mode: AnnouncementScanMode,
                notification_medium: UtxoNotificationMedium,
                maintain_utxo_index: bool,
            ) {
                if scan_mode == AnnouncementScanMode::FlagIndex && !maintain_utxo_index {
                    return;
                }

                let network = Network::Main;
                println!("maintain_utxo_index: {maintain_utxo_index}");

                let cli_args = cli_args::Args {
                    network,
                    utxo_index: maintain_utxo_index,
                    ..Default::default()
                };
                let mut alice =
                    mock_genesis_global_state(0, WalletEntropy::devnet_wallet(), cli_args.clone())
                        .await;

                let own_genkey_a = alice
                    .lock_guard_mut()
                    .await
                    .wallet_state
                    .wallet_entropy
                    .nth_spending_key(KeyType::Generation, 102);
                let own_genkey_b = alice
                    .lock_guard_mut()
                    .await
                    .wallet_state
                    .wallet_entropy
                    .nth_spending_key(KeyType::Generation, 232);
                let own_symkey = alice
                    .lock_guard_mut()
                    .await
                    .wallet_state
                    .wallet_entropy
                    .nth_spending_key(KeyType::Symmetric, 103);

                alice
                    .lock_guard_mut()
                    .await
                    .wallet_state
                    .bump_derivation_index(KeyType::Generation, 233)
                    .await;
                alice
                    .lock_guard_mut()
                    .await
                    .wallet_state
                    .bump_derivation_index(KeyType::Symmetric, 104)
                    .await;

                // Build a list of blocks sending lots of UTXOs around to self,
                // such that the wallet's balance never changes from the initial
                // 20. coins. Contains repeated addition records within a single
                // block since rescan must be able to handle this correctly.
                for i in 1..=10 {
                    let outputs = vec![
                        (
                            own_genkey_a.to_address(),
                            NativeCurrencyAmount::coins(1),
                            notification_medium,
                        ),
                        (
                            own_genkey_a.to_address(),
                            NativeCurrencyAmount::coins(1),
                            notification_medium,
                        ),
                        (
                            own_genkey_b.to_address(),
                            NativeCurrencyAmount::coins(2),
                            notification_medium,
                        ),
                        (
                            own_genkey_b.to_address(),
                            NativeCurrencyAmount::coins(i),
                            notification_medium,
                        ),
                        (
                            own_symkey.to_address(),
                            NativeCurrencyAmount::coins(1),
                            notification_medium,
                        ),
                    ];
                    let block = block_with_outputs(&mut alice, outputs).await;
                    let num_unique_outputs = block
                        .body()
                        .transaction_kernel
                        .outputs
                        .iter()
                        .unique()
                        .count();
                    let total_num_outputs = block.body().transaction_kernel.outputs.len();
                    assert_ne!(num_unique_outputs, total_num_outputs);
                    alice.set_new_tip(block).await.unwrap();
                }

                // Balance is still 20. Now send 15 coins to someone else, over
                // multiple blocks.
                let third_party_address =
                    GenerationReceivingAddress::derive_from_seed(Digest::default());
                for i in 1..=5 {
                    let output = vec![(third_party_address.into(), NativeCurrencyAmount::coins(i))];
                    let block = block_with_outputs(&mut alice, output).await;
                    alice.set_new_tip(block).await.unwrap();
                }

                let mut alice = alice.lock_guard_mut().await;

                let block_height_a = alice.chain.tip().header().height;
                let balance_timestamp = alice.chain.tip().header().timestamp;
                let expected_balance = NativeCurrencyAmount::coins(5);
                let balance = alice
                    .get_wallet_status_for_tip()
                    .await
                    .confirmed_available_balance(block_height_a, balance_timestamp);
                assert_eq!(
                    expected_balance, balance,
                    "Balance must be 5 after getting 20 and sending 15"
                );

                let mut balance_history = alice.get_balance_history().await;
                assert!(
                    !alice.get_balance_history().await.is_empty(),
                    "History list must not be empty after balance changes"
                );

                let spendable_utxos = alice.wallet_spendable_inputs().await;

                // Clear tables and rescan, and verify restored history.
                alice.wallet_state.wallet_db.clear_mutxos().await;
                assert!(
                    alice
                        .wallet_state
                        .wallet_db
                        .monitored_utxos()
                        .is_empty()
                        .await,
                    "MUTXO list must be empty after clear"
                );
                assert!(
                    alice.get_balance_history().await.is_empty(),
                    "History list must be empty after clear"
                );

                // Loop with two iterations to ensure wallet rescan is
                // idempotent.
                let tip_msa = alice.chain.tip_mutator_set_after();
                for _ in 0..2 {
                    alice
                        .rescan_wallet(0u64.into(), 15u64.into(), scan_mode)
                        .await
                        .unwrap();
                    let balance_again = alice
                        .get_wallet_status_for_tip()
                        .await
                        .confirmed_available_balance(block_height_a, balance_timestamp);
                    assert_eq!(
                        expected_balance, balance_again,
                        "Balance must be 5 after wallet rescan"
                    );
                    let mut balance_history_again = alice.get_balance_history().await;

                    assert_eq!(
                        balance_history.len(),
                        balance_history_again.len(),
                        "balance history length from rescan must agree with original"
                    );

                    // Only with a UTXO index can expenditure history be
                    // correctly restored.
                    if maintain_utxo_index {
                        // Demand equality under permutation, so sort by block height,
                        // then amount.
                        balance_history_again.sort_unstable_by_key(|a| (a.2, a.3));
                        balance_history.sort_unstable_by_key(|a| (a.2, a.3));
                        assert_eq!(
                            balance_history, balance_history_again,
                            "Balance histories must agree after clear and rescan"
                        );
                    }

                    let spendable_utxos_again = alice
                        .wallet_spendable_inputs_at_time(balance_timestamp)
                        .await;
                    assert_eq!(
                        spendable_utxos.total_native_coins(),
                        spendable_utxos_again.total_native_coins()
                    );

                    let utxos_orig: HashSet<_> = spendable_utxos.utxos().into_iter().collect();
                    let utxos_again: HashSet<_> =
                        spendable_utxos_again.utxos().into_iter().collect();
                    assert_eq!(utxos_orig, utxos_again);

                    for tx_input in spendable_utxos_again.iter() {
                        let item = tx_input.mutator_set_item();
                        let msmp = tx_input.mutator_set_mp();
                        assert!(
                            tip_msa.verify(item, msmp),
                            "Must produce correct MSMPs after rescan"
                        );
                    }

                    assert!(
                        !alice
                            .wallet_state
                            .wallet_db
                            .monitored_utxos()
                            .is_empty()
                            .await,
                        "Must be non-empty after rescan"
                    );
                }
            }

            let notification_mediums = [
                UtxoNotificationMedium::OffChain,
                UtxoNotificationMedium::OnChain,
            ];
            let scan_modes = [AnnouncementScanMode::Range, AnnouncementScanMode::FlagIndex];
            let utxo_index_options = [false, true];

            for ((notification_medium, scan_mode), with_utxo_index) in notification_mediums
                .into_iter()
                .cartesian_product(scan_modes.into_iter())
                .cartesian_product(utxo_index_options.into_iter())
            {
                prop(scan_mode, notification_medium, with_utxo_index).await;
            }
        }
    }

    mod restore_monitored_utxo_data {

        use super::*;

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn restore_monitored_utxos_from_recovery_data_duplicated_entries() {
            // Verify that duplicated entries in `incoming_randomness.dat` are
            // handled correctly.
            let network = Network::Main;
            let cli_args = cli_args::Args::default_with_network(network);
            let mut state =
                state_with_premine_and_self_mined_blocks(cli_args, [rand::rng().random()]).await;
            let mut state = state.lock_guard_mut().await;
            let orignal_mutxos = state
                .wallet_state
                .wallet_db
                .monitored_utxos()
                .get_all()
                .await;
            assert_eq!(
                5,
                orignal_mutxos.len(),
                "Expected one premine, four mining rewards"
            );

            // Clear databases, to verify recovery works.
            state.wallet_state.wallet_db.clear_mutxos().await;
            state.wallet_state.wallet_db.clear_expected_utxos().await;

            let recovery_data = state
                .wallet_state
                .read_utxo_ms_recovery_data()
                .await
                .unwrap();
            assert_eq!(
                5,
                recovery_data.len(),
                "Expected five entries in recovery data"
            );

            // Add duplicated entries to recovery data
            for recovery_element in recovery_data {
                state
                    .wallet_state
                    .store_utxo_ms_recovery_data(recovery_element)
                    .await
                    .unwrap();
            }
            assert_eq!(
                10,
                state
                    .wallet_state
                    .read_utxo_ms_recovery_data()
                    .await
                    .unwrap()
                    .len(),
                "Expected ten entries in recovery data"
            );
            assert!(
                state
                    .wallet_state
                    .wallet_db
                    .monitored_utxos()
                    .is_empty()
                    .await,
                "List of monitored UTXOs must be empty before attempting recovery"
            );

            // Perform this recovery, with duplicated entries. And verify that
            // the original list of monitored UTXOs is recovered.
            state
                .restore_monitored_utxos_from_recovery_data()
                .await
                .unwrap();
            let recovered_mutxos = state
                .wallet_state
                .wallet_db
                .monitored_utxos()
                .get_all()
                .await;
            for (original, recovered) in orignal_mutxos.into_iter().zip_eq(recovered_mutxos) {
                assert_eq!(original.utxo, recovered.utxo);
                assert_eq!(original.aocl_leaf_index, recovered.aocl_leaf_index);
                assert_eq!(original.sender_randomness, recovered.sender_randomness);
                assert_eq!(original.receiver_preimage, recovered.receiver_preimage);
            }
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn restore_monitored_utxos_from_recovery_data_test() {
            let network = Network::Main;
            let cli_args = cli_args::Args::default_with_network(network);
            let mut global_state_lock =
                state_with_premine_and_self_mined_blocks(cli_args, [rand::rng().random()]).await;

            // Delete everything from monitored UTXO and from raw-hash keys.
            let mut global_state = global_state_lock.lock_guard_mut().await;
            {
                assert_eq!(
                    5,
                    global_state
                        .wallet_state
                        .wallet_db
                        .monitored_utxos()
                        .len()
                        .await,
                    "MUTXO must have genesis element, composer rewards, and guesser rewards"
                );
                global_state.wallet_state.wallet_db.clear_mutxos().await;

                global_state
                    .wallet_state
                    .wallet_db
                    .clear_expected_utxos()
                    .await;

                assert!(
                    global_state
                        .wallet_state
                        .wallet_db
                        .monitored_utxos()
                        .is_empty()
                        .await
                );
                assert!(
                    global_state
                        .wallet_state
                        .wallet_db
                        .expected_utxos()
                        .is_empty()
                        .await
                );
            }

            // Recover the MUTXO from the recovery data, and verify that MUTXOs are restored
            // Also verify that this operation is idempotent by running it multiple times.
            let genesis_block = Block::genesis(network);
            let block1 = global_state.chain.archival_state().get_tip().await;
            for _ in 0..3 {
                global_state
                    .restore_monitored_utxos_from_recovery_data()
                    .await
                    .unwrap();
                let monitored_utxos = global_state.wallet_state.wallet_db.monitored_utxos();
                assert_eq!(
                    5,
                    monitored_utxos.len().await,
                    "MUTXO must have genesis elements and premine after recovery"
                );

                let mutxos = monitored_utxos.get_all().await;
                assert_eq!(
                    (
                        genesis_block.hash(),
                        genesis_block.header().timestamp,
                        genesis_block.header().height
                    ),
                    mutxos[0].confirmed_in_block,
                    "Historical information must be restored for premine UTXO"
                );

                for (i, mutxo) in mutxos.iter().enumerate().skip(1).take((1..=4).count()) {
                    assert_eq!(
                    (
                        block1.hash(),
                        block1.header().timestamp,
                        block1.header().height
                    ),
                    mutxo.confirmed_in_block,
                    "Historical information must be restored for composer and guesser UTXOs, i={i}"
                );
                }

                // Verify that the restored MUTXOs has accessible, valid
                // membership proofs.
                for mutxo in mutxos {
                    let ms_item = Tip5::hash(&mutxo.utxo);
                    let msmp = global_state
                        .utxo_validator()
                        .fetch_ms_membership_proof(&mutxo)
                        .await
                        .unwrap();
                    assert!(global_state
                        .chain
                        .tip()
                        .mutator_set_accumulator_after()
                        .unwrap()
                        .verify(ms_item, &msmp,));
                }
            }
        }

        #[derive(Debug, Clone)]
        enum RestoreMsMpMethod {
            Blocks,
            ArchivalMutatorSet,
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn resync_ms_membership_proofs_simple_test() {
            for restore_method in [
                RestoreMsMpMethod::Blocks,
                RestoreMsMpMethod::ArchivalMutatorSet,
            ] {
                let mut rng = rand::rng();
                let network = Network::RegTest;
                let cli_args = cli_args::Args {
                    network,
                    number_of_mps_per_utxo: 3,
                    ..Default::default()
                };
                let mut alice_state_lock =
                    mock_genesis_global_state(2, WalletEntropy::devnet_wallet(), cli_args).await;
                let mut alice = alice_state_lock.lock_guard_mut().await;

                // Verify that Alice has a monitored UTXO (from genesis)
                let genesis_block = Block::genesis(network);
                let seven_months = Timestamp::months(7);
                let launch = genesis_block.kernel.header.timestamp;
                assert!(!alice
                    .get_wallet_status_for_tip()
                    .await
                    .confirmed_available_balance(
                        genesis_block.header().height,
                        launch + seven_months
                    )
                    .is_zero());
                assert!(!alice.get_balance_history().await.is_empty());

                let bob_wallet_secret = WalletEntropy::new_random();
                let bob_key = bob_wallet_secret.nth_generation_spending_key(0);

                // 1. Create new block 1 and store it, but do not update wallet
                // with the new block.
                let (mock_block_1a, _) =
                    make_mock_block(&genesis_block, None, bob_key, rng.random(), network);

                {
                    alice
                        .chain
                        .archival_state_mut()
                        .set_new_tip(&mock_block_1a)
                        .await
                        .unwrap();
                    alice.chain.light_state_mut().update(mock_block_1a.clone());
                }

                // Verify that wallet is unsynced with mock_block_1a
                assert!(
                    alice
                        .wallet_state
                        .is_synced_to(genesis_block.hash(), false)
                        .await
                );
                assert!(
                    !alice
                        .wallet_state
                        .is_synced_to(mock_block_1a.hash(), false)
                        .await
                );

                // Call resync
                match restore_method {
                    RestoreMsMpMethod::Blocks => alice
                        .resync_membership_proofs_from_stored_blocks(mock_block_1a.hash())
                        .await
                        .unwrap(),
                    RestoreMsMpMethod::ArchivalMutatorSet => {
                        alice
                            .restore_monitored_utxos_from_archival_mutator_set()
                            .await
                    }
                };

                // Verify that MPs are valid
                assert!(wallet_state_has_all_valid_mps(&alice.wallet_state, &mock_block_1a).await, "All monitored UTXOs must have valid MPs after restoration. restore_method: {restore_method:?}");

                // Verify that wallet is marked as synced
                assert!(
                    alice
                        .wallet_state
                        .is_synced_to(mock_block_1a.hash(), false)
                        .await,
                    "Wallet must be marked as synced after restoration."
                );
            }
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn resync_ms_membership_proofs_fork_test() {
            let network = Network::Main;
            let mut rng = rand::rng();

            for restore_method in [
                RestoreMsMpMethod::Blocks,
                RestoreMsMpMethod::ArchivalMutatorSet,
            ] {
                let mut alice = mock_genesis_global_state(
                    2,
                    WalletEntropy::devnet_wallet(),
                    cli_args::Args::default_with_network(network),
                )
                .await;
                let mut alice = alice.lock_guard_mut().await;
                let alice_key = alice
                    .wallet_state
                    .wallet_entropy
                    .nth_generation_spending_key(0);

                // 1. Create new block 1a where we receive a coinbase UTXO, store it
                let genesis_block = alice.chain.archival_state().get_tip().await;
                let (mock_block_1a, composer_expected_utxos_1a) =
                    make_mock_block(&genesis_block, None, alice_key, rng.random(), network);
                alice
                    .wallet_state
                    .add_expected_utxos(composer_expected_utxos_1a)
                    .await;
                alice.set_new_tip(mock_block_1a.clone()).await.unwrap();

                // Verify that wallet has monitored UTXOs, 1 from genesis, 2 from
                // block 1a.
                assert_eq!(
                    3,
                    alice
                        .get_wallet_status_for_tip()
                        .await
                        .synced_unspent(None)
                        .count()
                );
                assert_eq!(3, alice.get_balance_history().await.len());

                // Make a new fork from genesis that makes us lose the composer UTXOs
                // of block 1a.
                let bob_wallet_secret = WalletEntropy::new_random();
                let bob_key = bob_wallet_secret.nth_generation_spending_key(0);
                let mut parent_block = genesis_block;
                for _ in 0..5 {
                    let (next_block, _) =
                        make_mock_block(&parent_block, None, bob_key, rng.random(), network);
                    alice.set_new_tip(next_block.clone()).await.unwrap();
                    parent_block = next_block;
                }

                // Call resync which fails to sync the UTXO that was abandoned when block 1a was abandoned
                match restore_method {
                    RestoreMsMpMethod::Blocks => alice
                        .resync_membership_proofs_from_stored_blocks(parent_block.hash())
                        .await
                        .unwrap(),
                    RestoreMsMpMethod::ArchivalMutatorSet => {
                        alice
                            .restore_monitored_utxos_from_archival_mutator_set()
                            .await
                    }
                }

                // Verify that two MUTXOs are unsynced, and that 1 (from genesis) is synced
                let alice_wallet_status_after_reorg = alice.get_wallet_status_for_tip().await;
                assert_eq!(
                    1,
                    alice_wallet_status_after_reorg.synced_unspent(None).count()
                );
                assert_eq!(2, alice_wallet_status_after_reorg.num_unsynced());

                // Verify that the MUTXO from block 1a is considered abandoned, and that the one from
                // genesis block is not.
                let monitored_utxos = alice.wallet_state.wallet_db.monitored_utxos();
                assert!(
                    !monitored_utxos
                        .get(0)
                        .await
                        .was_abandoned(alice.chain.archival_state())
                        .await
                );
                assert!(
                    monitored_utxos
                        .get(1)
                        .await
                        .was_abandoned(alice.chain.archival_state())
                        .await
                );
            }
        }

        #[apply(shared_tokio_runtime)]
        async fn resync_ms_membership_proofs_across_stale_fork() {
            let network = Network::Main;
            let mut rng = rand::rng();

            for restore_method in [
                RestoreMsMpMethod::Blocks,
                RestoreMsMpMethod::ArchivalMutatorSet,
            ] {
                let cli_args = cli_args::Args {
                    network,
                    number_of_mps_per_utxo: 3,
                    ..Default::default()
                };
                let mut alice =
                    mock_genesis_global_state(2, WalletEntropy::devnet_wallet(), cli_args).await;
                alice.force_wallet_membership_proof_maintance().await;

                let mut alice = alice.lock_guard_mut().await;
                let alice_key = alice
                    .wallet_state
                    .wallet_entropy
                    .nth_generation_spending_key(0);
                let bob_secret = WalletEntropy::new_random();
                let bob_key = bob_secret.nth_generation_spending_key(0);

                // 1. Create new block 1 where Alice receives two composer UTXOs, store it.
                let genesis_block = alice.chain.archival_state().get_tip().await;
                let (block_1, alice_composer_expected_utxos_1) =
                    make_mock_block(&genesis_block, None, alice_key, rng.random(), network);
                {
                    alice
                        .wallet_state
                        .add_expected_utxos(alice_composer_expected_utxos_1)
                        .await;
                    alice.set_new_tip(block_1.clone()).await.unwrap();

                    // Verify that composer UTXOs were recorded
                    assert_eq!(
                        3,
                        alice
                            .get_wallet_status_for_tip()
                            .await
                            .synced_unspent(None)
                            .count()
                    );
                }

                let num_blocks_per_branch = 40;
                let [a_blocks, b_blocks, c_blocks] = helper::make_3_branches(
                    network,
                    &block_1,
                    &genesis_block,
                    num_blocks_per_branch,
                    &bob_key,
                )
                .await;

                println!(
                    "a_blocks put counts: {}",
                    a_blocks
                        .iter()
                        .map(|block| format!(
                            "{}/{}",
                            block.body().transaction_kernel.inputs.len(),
                            block.body().transaction_kernel.outputs.len()
                        ))
                        .join(", ")
                );
                println!(
                    "b_blocks put counts: {}",
                    b_blocks
                        .iter()
                        .map(|block| format!(
                            "{}/{}",
                            block.body().transaction_kernel.inputs.len(),
                            block.body().transaction_kernel.outputs.len()
                        ))
                        .join(", ")
                );
                println!(
                    "c_blocks put counts: {}",
                    c_blocks
                        .iter()
                        .map(|block| format!(
                            "{}/{}",
                            block.body().transaction_kernel.inputs.len(),
                            block.body().transaction_kernel.outputs.len()
                        ))
                        .join(", ")
                );

                // Add blocks on top of 1, *not* mined by Alice
                for branch_block in a_blocks {
                    alice.set_new_tip(branch_block).await.unwrap();
                }

                // Verify that all both MUTXOs have synced MPs
                let wallet_status_on_a_fork = alice.get_wallet_status_for_tip().await;

                assert_eq!(3, wallet_status_on_a_fork.synced_unspent(None).count());

                // Fork away from the "a" chain to the "b" chain, with block 1 as LUCA
                let fork_b_block = b_blocks.last().unwrap().to_owned();
                for branch_block in b_blocks {
                    alice.set_new_tip(branch_block).await.unwrap();
                }

                // Verify that there are zero MUTXOs with synced MPs
                let alice_wallet_status_on_b_fork_before_resync =
                    alice.get_wallet_status_for_tip().await;
                assert_eq!(
                    0,
                    alice_wallet_status_on_b_fork_before_resync
                        .synced_unspent(None)
                        .count()
                );
                assert_eq!(
                    3,
                    alice_wallet_status_on_b_fork_before_resync.num_unsynced()
                );

                // Run the resync and verify that MPs are synced
                match restore_method {
                    RestoreMsMpMethod::Blocks => alice
                        .resync_membership_proofs_from_stored_blocks(fork_b_block.hash())
                        .await
                        .unwrap(),
                    RestoreMsMpMethod::ArchivalMutatorSet => {
                        alice
                            .restore_monitored_utxos_from_archival_mutator_set()
                            .await
                    }
                };

                let wallet_status_on_b_fork_after_resync = alice.get_wallet_status_for_tip().await;
                assert_eq!(
                    3,
                    wallet_status_on_b_fork_after_resync
                        .synced_unspent(None)
                        .count(),
                    "Expected 3 synced UTXOs, restore_method: {restore_method:?}"
                );
                assert_eq!(
                    0,
                    wallet_status_on_b_fork_after_resync.num_unsynced(),
                    "Expected 0 unsynced UTXOs, restore_method: {restore_method:?}"
                );

                // Make a new chain c with genesis block as LUCA. Verify that the genesis UTXO can be synced
                // to this new chain
                let fork_c_block = c_blocks.last().unwrap().to_owned();
                for branch_block in c_blocks {
                    alice.set_new_tip(branch_block).await.unwrap();
                }

                // Verify that there are zero MUTXOs with synced MPs
                let alice_wallet_status_on_c_fork_before_resync =
                    alice.get_wallet_status_for_tip().await;
                assert_eq!(
                    0,
                    alice_wallet_status_on_c_fork_before_resync
                        .synced_unspent(None)
                        .count()
                );
                assert_eq!(
                    3,
                    alice_wallet_status_on_c_fork_before_resync.num_unsynced()
                );

                // Run the resync and verify that UTXO from genesis is synced, but that
                // UTXO from 1a is not synced.
                match restore_method {
                    RestoreMsMpMethod::Blocks => alice
                        .resync_membership_proofs_from_stored_blocks(fork_c_block.hash())
                        .await
                        .unwrap(),
                    RestoreMsMpMethod::ArchivalMutatorSet => {
                        alice
                            .restore_monitored_utxos_from_archival_mutator_set()
                            .await
                    }
                };

                let alice_ws_c_after_resync = alice.get_wallet_status_for_tip().await;
                assert_eq!(1, alice_ws_c_after_resync.synced_unspent(None).count());
                assert_eq!(2, alice_ws_c_after_resync.num_unsynced());

                // Also check that UTXO from 1a is considered abandoned
                let alice_mutxos = alice.wallet_state.wallet_db.monitored_utxos();
                assert!(
                    !alice_mutxos
                        .get(0)
                        .await
                        .was_abandoned(alice.chain.archival_state())
                        .await
                );
                for i in 1..=2 {
                    assert!(
                        alice_mutxos
                            .get(i)
                            .await
                            .was_abandoned(alice.chain.archival_state())
                            .await
                    );
                }
            }
        }
    }

    #[traced_test]
    #[apply(shared_tokio_runtime)]
    async fn flaky_mutator_set_test() {
        // Test various parts of the state update when a block contains multiple inputs and outputs
        // Scenario: Three parties: Alice, Bob, and Premine Receiver, mine blocks and pass coins
        // around.

        let mut rng: StdRng = StdRng::seed_from_u64(0x03ce12210c467f93u64);
        let network = Network::Testnet(42);

        let cli_args = cli_args::Args {
            guesser_fraction: 0.0,
            network,
            ..Default::default()
        };
        let mut premine_receiver =
            mock_genesis_global_state(3, WalletEntropy::devnet_wallet(), cli_args.clone()).await;
        let genesis_spending_key = premine_receiver
            .lock_guard()
            .await
            .wallet_state
            .wallet_entropy
            .nth_generation_spending_key_for_tests(0);

        let wallet_secret_alice = WalletEntropy::new_pseudorandom(rng.random());
        let alice_spending_key = wallet_secret_alice.nth_generation_spending_key_for_tests(0);
        let mut alice = mock_genesis_global_state(3, wallet_secret_alice, cli_args.clone()).await;

        let wallet_secret_bob = WalletEntropy::new_pseudorandom(rng.random());
        let bob_spending_key = wallet_secret_bob.nth_generation_spending_key_for_tests(0);
        let mut bob = mock_genesis_global_state(3, wallet_secret_bob, cli_args.clone()).await;

        let genesis_block = Block::genesis(network);
        let in_seven_months = genesis_block.kernel.header.timestamp + Timestamp::months(7);
        let in_eight_months = in_seven_months + Timestamp::months(1);

        let (coinbase_transaction, coinbase_expected_utxos) =
            make_coinbase_transaction_from_state_lock(
                &genesis_block,
                &premine_receiver,
                in_seven_months,
                TritonVmProofJobOptions::default_with_network(network),
            )
            .await
            .unwrap();

        let block_height = BlockHeight::genesis();
        let consensus_rule_set = ConsensusRuleSet::infer_from(network, block_height);
        assert!(
            coinbase_transaction
                .is_valid(network, consensus_rule_set)
                .await
        );
        assert!(coinbase_transaction
            .is_confirmable_relative_to(&genesis_block.mutator_set_accumulator_after().unwrap(),));

        // Send two outputs each to Alice and Bob, from genesis receiver
        let sender_randomness: Digest = rng.random();
        let tx_outputs = |amts: Vec<NativeCurrencyAmount>, receiver: ReceivingAddress| {
            amts.into_iter()
                .map(|amt| {
                    TxOutput::onchain_native_currency(
                        amt,
                        sender_randomness,
                        receiver.clone(),
                        false,
                    )
                })
                .collect_vec()
        };
        let tx_outputs_for_alice = tx_outputs(
            vec![
                NativeCurrencyAmount::coins(1),
                NativeCurrencyAmount::coins(2),
            ],
            alice_spending_key.to_address().into(),
        );
        let tx_outputs_for_bob = tx_outputs(
            vec![
                NativeCurrencyAmount::coins(3),
                NativeCurrencyAmount::coins(4),
            ],
            bob_spending_key.to_address().into(),
        );

        let fee = NativeCurrencyAmount::one_nau();
        let genesis_key = premine_receiver
            .lock_guard_mut()
            .await
            .wallet_state
            .next_unused_spending_key(KeyType::Generation)
            .await;
        let config_alice_and_bob = TxCreationConfig::default()
            .recover_change_off_chain(genesis_key.clone())
            .with_prover_capability(TxProvingCapability::SingleProof);
        let tx_outputs_for_alice_and_bob =
            [tx_outputs_for_alice.clone(), tx_outputs_for_bob.clone()].concat();

        let artifacts_alice_and_bob = premine_receiver
            .api()
            .tx_initiator_internal()
            .create_transaction(
                tx_outputs_for_alice_and_bob.clone().into(),
                fee,
                in_seven_months,
                config_alice_and_bob,
                consensus_rule_set,
            )
            .await
            .unwrap();
        assert_eq!(
            tx_outputs_for_alice_and_bob.len() + 1,
            artifacts_alice_and_bob.details.tx_outputs.len(),
            "Expected change output to genesis receiver"
        );

        let tx_to_alice_and_bob: Transaction = artifacts_alice_and_bob.transaction.into();
        assert!(
            tx_to_alice_and_bob
                .is_valid(network, consensus_rule_set)
                .await
        );
        assert!(tx_to_alice_and_bob
            .is_confirmable_relative_to(&genesis_block.mutator_set_accumulator_after().unwrap(),));

        // Expect change output
        let change_output = (*artifacts_alice_and_bob.details.tx_outputs)
            .clone()
            .pop()
            .unwrap();
        premine_receiver
            .global_state_lock
            .lock_guard_mut()
            .await
            .wallet_state
            .add_expected_utxo(ExpectedUtxo::new(
                change_output.utxo(),
                change_output.sender_randomness(),
                genesis_key.privacy_preimage(),
                UtxoNotifier::Myself,
            ))
            .await;

        let block_transaction = BlockTransaction::merge(
            coinbase_transaction.into(),
            tx_to_alice_and_bob,
            Default::default(),
            TritonVmJobQueue::get_instance(),
            TritonVmProofJobOptions::default_with_network(network),
            consensus_rule_set,
        )
        .await
        .unwrap();

        let (mut block_1, _) = Block::compose(
            genesis_block.clone(),
            block_transaction,
            in_seven_months,
            alice
                .lock_guard()
                .await
                .composer_witness(&genesis_block)
                .await
                .unwrap(),
            TritonVmJobQueue::get_instance(),
            TritonVmProofJobOptions::default_with_network(network),
        )
        .await
        .unwrap();
        guess_for_tests(&mut block_1, &alice).await;

        assert!(
            block_1
                .is_valid(&genesis_block, in_seven_months, network)
                .await
        );

        println!("Accumulated transaction into block_1.");
        println!(
            "Transaction has {} inputs (removal records) and {} outputs (addition records)",
            block_1.kernel.body.transaction_kernel.inputs.len(),
            block_1.kernel.body.transaction_kernel.outputs.len()
        );

        // Update states with `block_1`
        let expected_utxos_for_alice = alice
            .lock_guard()
            .await
            .wallet_state
            .extract_expected_utxos(tx_outputs_for_alice.iter(), UtxoNotifier::Cli);
        alice
            .lock_guard_mut()
            .await
            .wallet_state
            .add_expected_utxos(expected_utxos_for_alice)
            .await;

        let expected_utxos_for_bob_1 = bob
            .lock_guard()
            .await
            .wallet_state
            .extract_expected_utxos(tx_outputs_for_bob.iter(), UtxoNotifier::Cli);
        bob.lock_guard_mut()
            .await
            .wallet_state
            .add_expected_utxos(expected_utxos_for_bob_1)
            .await;

        premine_receiver
            .set_new_self_composed_tip(
                block_1.clone(),
                coinbase_expected_utxos
                    .into_iter()
                    .map(|expected_utxo| {
                        ExpectedUtxo::new(
                            expected_utxo.utxo,
                            expected_utxo.sender_randomness,
                            genesis_spending_key.receiver_preimage(),
                            UtxoNotifier::OwnMinerComposeBlock,
                        )
                    })
                    .collect_vec(),
            )
            .await
            .unwrap();

        for state_lock in [&mut alice, &mut bob] {
            state_lock.set_new_tip(block_1.clone()).await.unwrap();
        }

        assert_eq!(
            4,
            premine_receiver
                .lock_guard_mut()
                .await
                .wallet_state
                .wallet_db
                .monitored_utxos()
                .len().await, "Premine receiver must have 4 monitored UTXOs after block 1: change from transaction, 2 coinbases from block 1, and premine UTXO"
        );

        assert_eq!(
            NativeCurrencyAmount::coins(3),
            alice
                .lock_guard()
                .await
                .get_wallet_status_for_tip()
                .await
                .confirmed_available_balance(block_1.header().height, in_seven_months)
        );
        assert_eq!(
            NativeCurrencyAmount::coins(7),
            bob.lock_guard()
                .await
                .get_wallet_status_for_tip()
                .await
                .confirmed_available_balance(block_1.header().height, in_seven_months)
        );
        // TODO: No idea why this isn't working. It's off by 1 NAU?
        // {
        //     let expected = NativeCurrencyAmount::coins(74);
        //     let got = premine_receiver
        //         .lock_guard()
        //         .await
        //         .get_wallet_status_for_tip()
        //         .await
        //         .synced_unspent_available_amount(in_seven_months);
        //     assert_eq!(
        //         expected, got,
        //         "premine receiver's balance should be 74: mining reward / 2 + premine - sent - fee + fee. Expected: {expected:?}\nGot: {got}"
        //     );
        // }

        // Make two transactions: Alice sends two UTXOs to Genesis and Bob sends three UTXOs to genesis
        let tx_outputs_from_alice = tx_outputs(
            vec![
                NativeCurrencyAmount::coins(1),
                NativeCurrencyAmount::coins(1),
            ],
            genesis_spending_key.to_address().into(),
        );

        let config_alice = TxCreationConfig::default()
            .recover_change_off_chain(alice_spending_key.into())
            .with_network(network)
            .with_prover_capability(TxProvingCapability::SingleProof);
        let artifacts_from_alice = alice
            .api()
            .tx_initiator_internal()
            .create_transaction(
                tx_outputs_from_alice.clone().into(),
                NativeCurrencyAmount::coins(1),
                in_eight_months,
                config_alice,
                consensus_rule_set,
            )
            .await
            .unwrap();
        let tx_from_alice = artifacts_from_alice.transaction;
        assert_eq!(
            tx_outputs_from_alice.len(),
            artifacts_from_alice.details.tx_outputs.len(),
            "No change for Alice as she spent it all"
        );

        assert!(tx_from_alice.is_valid(network, consensus_rule_set).await);
        assert!(tx_from_alice
            .is_confirmable_relative_to(&block_1.mutator_set_accumulator_after().unwrap(),));

        // make bob's transaction
        let tx_outputs_from_bob = tx_outputs(
            vec![
                NativeCurrencyAmount::coins(2),
                NativeCurrencyAmount::coins(2),
                NativeCurrencyAmount::coins(2),
            ],
            genesis_spending_key.to_address().into(),
        );

        let config_bob = TxCreationConfig::default()
            .recover_change_off_chain(bob_spending_key.into())
            .with_network(network)
            .with_prover_capability(TxProvingCapability::SingleProof);
        let artifacts_from_bob = bob
            .api()
            .tx_initiator_internal()
            .create_transaction(
                tx_outputs_from_bob.clone().into(),
                NativeCurrencyAmount::coins(1),
                in_eight_months,
                config_bob,
                consensus_rule_set,
            )
            .await
            .unwrap();
        let tx_from_bob = artifacts_from_bob.transaction;

        assert_eq!(
            tx_outputs_from_bob.len(),
            artifacts_from_bob.details.tx_outputs.len(),
            "No change for Bob as he spent it all"
        );

        assert!(tx_from_bob.is_valid(network, consensus_rule_set).await);
        assert!(tx_from_bob
            .is_confirmable_relative_to(&block_1.mutator_set_accumulator_after().unwrap(),));

        let light_state = &premine_receiver
            .global_state_lock
            .lock_guard()
            .await
            .chain
            .light_state_clone();

        // Make block_2 with tx that contains:
        // - 4 inputs: 2 from Alice and 2 from Bob
        // - 7 outputs: 2 from Alice to Genesis, 3 from Bob to Genesis, and 2 coinbases
        let (coinbase_transaction2, _expected_utxo) = make_coinbase_transaction_from_state_lock(
            light_state.tip(),
            &premine_receiver,
            in_eight_months,
            TritonVmProofJobOptions::default_with_network(network),
        )
        .await
        .unwrap();
        assert!(
            coinbase_transaction2
                .is_valid(network, consensus_rule_set)
                .await
        );
        assert!(coinbase_transaction2
            .is_confirmable_relative_to(&block_1.mutator_set_accumulator_after().unwrap(),));

        let block_transaction2 = BlockTransaction::merge(
            coinbase_transaction2.into(),
            tx_from_alice.into(),
            Default::default(),
            TritonVmJobQueue::get_instance(),
            TritonVmProofJobOptions::default_with_network(network),
            consensus_rule_set,
        )
        .await
        .unwrap();
        let block_transaction2 = BlockTransaction::merge(
            block_transaction2.into(),
            tx_from_bob.into(),
            Default::default(),
            TritonVmJobQueue::get_instance(),
            TritonVmProofJobOptions::default_with_network(network),
            consensus_rule_set,
        )
        .await
        .unwrap();

        assert!(
            Transaction::from(block_transaction2.clone())
                .is_valid(network, consensus_rule_set)
                .await
        );

        // We can't check confirmability of transaction since its records are now packed.
        // So we produce a block instead and validate it.
        let (block_2, _) = Block::compose(
            block_1.clone(),
            block_transaction2,
            in_eight_months,
            alice
                .lock_guard()
                .await
                .composer_witness(&block_1)
                .await
                .unwrap(),
            TritonVmJobQueue::get_instance(),
            TritonVmProofJobOptions::default_with_network(network),
        )
        .await
        .unwrap();
        assert!(block_2.is_valid(&block_1, in_eight_months, network).await);

        assert_eq!(4, block_2.kernel.body.transaction_kernel.inputs.len());
        assert_eq!(7, block_2.kernel.body.transaction_kernel.outputs.len());
    }

    #[traced_test]
    #[apply(shared_tokio_runtime)]
    async fn mock_global_state_is_valid() {
        // Verify that the states, not just the blocks, are valid.

        let network = Network::Testnet(42);
        let mut global_state_lock = mock_genesis_global_state(
            2,
            WalletEntropy::devnet_wallet(),
            cli_args::Args::default_with_network(network),
        )
        .await;
        let genesis_block = Block::genesis(network);
        let now = genesis_block.kernel.header.timestamp + Timestamp::hours(1);

        let block1 = fake_valid_block_proposal_successor_for_test(
            &genesis_block,
            now,
            Default::default(),
            network,
        )
        .await;

        global_state_lock.set_new_tip(block1).await.unwrap();

        assert!(
            global_state_lock
                .lock_guard()
                .await
                .chain
                .tip()
                .is_valid(&genesis_block, now, network)
                .await,
            "light state tip must be a valid block"
        );
        assert!(
            global_state_lock
                .lock_guard()
                .await
                .chain
                .archival_state()
                .get_tip()
                .await
                .is_valid(&genesis_block, now, network)
                .await,
            "archival state tip must be a valid block"
        );
    }

    mod block_proposals {
        use super::*;
        use crate::application::loops::mine_loop::tests::make_coinbase_transaction_from_state_lock;
        use crate::tests::shared::blocks::invalid_empty_block1_with_guesser_fraction;

        #[apply(shared_tokio_runtime)]
        async fn dont_guess_when_block_proposal_not_known() {
            let gsl = mock_genesis_global_state(
                2,
                WalletEntropy::devnet_wallet(),
                cli_args::Args::default_with_network(Network::Main),
            )
            .await;
            assert!(
                !gsl.lock_guard()
                    .await
                    .current_block_proposal_meets_threshold(),
                "Must return false when no proposal is known"
            );
        }

        #[apply(shared_tokio_runtime)]
        async fn dont_guess_when_block_proposal_too_cheap() {
            let network = Network::Main;
            let mut gsl = mock_genesis_global_state(
                2,
                WalletEntropy::devnet_wallet(),
                cli_args::Args {
                    network,
                    minimum_guesser_fraction: 0.5f64,
                    ..Default::default()
                },
            )
            .await;
            let mut gsl = gsl.lock_guard_mut().await;

            let too_cheap = invalid_empty_block1_with_guesser_fraction(network, 0.1).await;
            gsl.mining_state.block_proposal = BlockProposal::ForeignComposition(too_cheap.clone());
            assert!(
                !gsl.current_block_proposal_meets_threshold(),
                "Must return false when no proposal is too cheap"
            );

            let not_too_cheap = invalid_empty_block1_with_guesser_fraction(network, 0.55).await;
            gsl.mining_state.block_proposal = BlockProposal::ForeignComposition(not_too_cheap);
            assert!(
                gsl.current_block_proposal_meets_threshold(),
                "Must return true when proposal pays enough"
            );

            gsl.mining_state.block_proposal = BlockProposal::OwnComposition((too_cheap, vec![]));
            assert!(
                gsl.current_block_proposal_meets_threshold(),
                "Must return true when proposal is own"
            );
        }

        #[apply(shared_tokio_runtime)]
        async fn dont_guess_when_block_proposal_retired() {
            use neptune_consensus::transaction::announcement::Announcement;

            let network = Network::Main;
            let mut gsl = mock_genesis_global_state(
                2,
                WalletEntropy::devnet_wallet(),
                cli_args::Args::default_with_network(network),
            )
            .await;
            let mut gsl = gsl.lock_guard_mut().await;

            let mut retired = invalid_empty_block1_with_guesser_fraction(network, 0.55).await;
            retired.set_transaction_kernel(
                TransactionKernelModifier::default()
                    .announcements(vec![Announcement::retirement(
                        Timestamp::now() - Timestamp::hours(1),
                    )])
                    .modify(retired.body().transaction_kernel.clone()),
            );

            gsl.mining_state.block_proposal = BlockProposal::ForeignComposition(retired.clone());
            assert!(!gsl.current_block_proposal_meets_threshold());

            gsl.mining_state.block_proposal = BlockProposal::OwnComposition((retired, vec![]));
            assert!(!gsl.current_block_proposal_meets_threshold());
        }

        #[apply(shared_tokio_runtime)]
        async fn favor_incoming_block_proposal_test() {
            let network = Network::Main;
            async fn block1_proposal(
                global_state_lock: &GlobalStateLock,
                network: Network,
            ) -> Block {
                let genesis_block = Block::genesis(global_state_lock.cli().network);
                let timestamp = genesis_block.header().timestamp + Timestamp::hours(1);
                let (cb, _) = make_coinbase_transaction_from_state_lock(
                    &genesis_block,
                    global_state_lock,
                    timestamp,
                    global_state_lock
                        .cli()
                        .proof_job_options_primitive_witness(),
                )
                .await
                .unwrap();

                let coinbase_kernel = TransactionKernelModifier::default()
                    .merge_bit(true)
                    .modify(cb.kernel);
                let coinbase_transaction = Transaction {
                    kernel: coinbase_kernel,
                    proof: cb.proof,
                };

                Block::block_template_invalid_proof(
                    &genesis_block,
                    BlockTransaction::try_from(coinbase_transaction).unwrap(),
                    timestamp,
                    None,
                    network,
                )
            }

            let mut global_state_lock_small = mock_genesis_global_state(
                2,
                WalletEntropy::devnet_wallet(),
                cli_args::Args {
                    network,
                    guesser_fraction: 0.1,
                    ..Default::default()
                },
            )
            .await;
            let global_state_lock_big = mock_genesis_global_state(
                2,
                WalletEntropy::devnet_wallet(),
                cli_args::Args {
                    network,
                    guesser_fraction: 0.5,
                    ..Default::default()
                },
            )
            .await;
            let small_guesser_fraction = block1_proposal(&global_state_lock_small, network).await;
            let small_prev_block_digest = small_guesser_fraction.header().prev_block_digest;
            let big_guesser_fraction = block1_proposal(&global_state_lock_big, network).await;
            let big_prev_block_digest = big_guesser_fraction.header().prev_block_digest;

            let mut state = global_state_lock_small
                .global_state_lock
                .lock_guard_mut()
                .await;
            assert!(
                state
                    .favor_incoming_block_proposal(
                        small_prev_block_digest,
                        small_guesser_fraction
                            .body()
                            .total_guesser_reward()
                            .unwrap()
                    )
                    .is_ok(),
                "Must favor low guesser fee over none"
            );

            state.mining_state.block_proposal =
                BlockProposal::foreign_proposal(small_guesser_fraction.clone());
            assert!(
                state
                    .favor_incoming_block_proposal(
                        big_prev_block_digest,
                        big_guesser_fraction.body().total_guesser_reward().unwrap()
                    )
                    .is_ok(),
                "Must favor big guesser fee over low"
            );

            state.mining_state.block_proposal =
                BlockProposal::foreign_proposal(big_guesser_fraction.clone());
            assert_eq!(
                BlockProposalRejectError::InsufficientFee {
                    current: Some(big_guesser_fraction.body().total_guesser_reward().unwrap()),
                    received: big_guesser_fraction.body().total_guesser_reward().unwrap()
                },
                state
                    .favor_incoming_block_proposal(
                        big_prev_block_digest,
                        big_guesser_fraction.body().total_guesser_reward().unwrap()
                    )
                    .unwrap_err(),
                "Must favor existing over incoming equivalent"
            );
        }
    }

    mod state_update_on_reorganizations {
        use super::*;

        async fn assert_correct_global_state(
            global_state: &GlobalState,
            expected_tip: Block,
            expected_parent: Option<Block>,
            expected_num_blocks_at_tip_height: usize,
            expected_num_spendable_utxos: usize,
        ) {
            // Verifying light state integrity
            let expected_tip_digest = expected_tip.hash();
            assert_eq!(expected_tip_digest, global_state.chain.tip().hash());

            global_state
                .chain
                .archival_state()
                .assert_consistent(&expected_tip)
                .await;

            let tip_height = expected_tip.header().height;
            assert_eq!(
                expected_num_blocks_at_tip_height,
                global_state
                    .chain
                    .archival_state()
                    .block_height_to_block_digests(tip_height)
                    .await
                    .len(),
                "Exactly {expected_num_blocks_at_tip_height} blocks at height must be known"
            );

            if let Some(expected_parent) = expected_parent {
                let expected_parent_digest = expected_parent.hash();
                assert_eq!(
                    expected_parent_digest,
                    global_state
                        .chain
                        .archival_state()
                        .get_tip_parent()
                        .await
                        .unwrap()
                        .hash()
                );
            }

            // Peek into wallet
            let tip_msa = expected_tip
                .mutator_set_accumulator_after()
                .unwrap()
                .clone();
            let mutxos = global_state
                .wallet_state
                .wallet_db
                .monitored_utxos()
                .get_all()
                .await;
            let mut mutxos_on_tip = vec![];
            for mutxo in mutxos {
                if !mutxo
                    .was_abandoned(global_state.chain.archival_state())
                    .await
                {
                    mutxos_on_tip.push(mutxo);
                }
            }

            assert_eq!(
                expected_num_spendable_utxos,
                mutxos_on_tip.len(),
                "Number of monitored UTXOS at height {tip_height} must match expected value of {expected_num_spendable_utxos}"
            );
            let utxo_validator = global_state.utxo_validator();
            for mutxo in mutxos_on_tip {
                let msmp = utxo_validator
                    .fetch_ms_membership_proof(&mutxo)
                    .await
                    .expect("Must be able to get membership proof, one way or another");
                let item = Tip5::hash(&mutxo.utxo);
                assert!(
                    tip_msa.verify(item, &msmp),
                    "Must have access to membership proofs for all monitored UTXOs"
                );
            }
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn can_handle_deep_reorganization() {
            // Mine 60 blocks, then switch to a new chain branching off from
            // genesis block. Verify that state is integral after each block.
            let network = Network::Main;
            let mut rng = rand::rng();
            let genesis_block = Block::genesis(network);
            let wallet_secret = WalletEntropy::devnet_wallet();
            let spending_key = wallet_secret.nth_generation_spending_key(0);

            let mut global_state_lock = mock_genesis_global_state(
                2,
                wallet_secret.clone(),
                cli_args::Args::default_with_network(network),
            )
            .await;

            // Branch A
            let mut previous_block = genesis_block.clone();
            for block_height in 1..60 {
                let (next_block, expected) =
                    make_mock_block(&previous_block, None, spending_key, rng.random(), network);
                global_state_lock
                    .set_new_self_composed_tip(next_block.clone(), expected)
                    .await
                    .unwrap();
                let global_state = global_state_lock.lock_guard().await;
                assert_correct_global_state(
                    &global_state,
                    next_block.clone(),
                    Some(previous_block.clone()),
                    1,
                    2 * block_height + 1,
                )
                .await;
                previous_block = next_block;
            }

            // Branch B
            previous_block = genesis_block.clone();
            for block_height in 1..60 {
                let (next_block, expected) =
                    make_mock_block(&previous_block, None, spending_key, rng.random(), network);
                global_state_lock
                    .set_new_self_composed_tip(next_block.clone(), expected)
                    .await
                    .unwrap();

                // Resync membership proofs after block 1 on branch B, otherwise
                // the genesis block's premine UTXO will not have a valid
                // membership proof.
                let mut global_state = global_state_lock.lock_guard_mut().await;
                if block_height == 1 {
                    global_state.resync_membership_proofs().await.unwrap();
                }

                assert_correct_global_state(
                    &global_state,
                    next_block.clone(),
                    Some(previous_block.clone()),
                    2,
                    2 * block_height + 1,
                )
                .await;
                previous_block = next_block;
            }

            // Can roll back to genesis
            let mut global_state = global_state_lock.lock_guard_mut().await;
            global_state
                .set_new_tip(genesis_block.clone())
                .await
                .unwrap();
            assert_correct_global_state(&global_state, genesis_block.clone(), None, 1, 1).await;
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn can_store_block_without_marking_it_as_tip_1_block() {
            // Verify that [GlobalState::store_block_not_tip] stores block
            // correctly, and that [GlobalState::set_new_tip] can be used to
            // build upon blocks stored through the former method.
            let network = Network::Main;
            let mut rng = rand::rng();
            let genesis_block = Block::genesis(network);
            let wallet_secret = WalletEntropy::new_random();

            let mut alice = mock_genesis_global_state(
                2,
                wallet_secret.clone(),
                cli_args::Args::default_with_network(network),
            )
            .await;

            let mut alice = alice.global_state_lock.lock_guard_mut().await;
            assert_eq!(genesis_block.hash(), alice.chain.tip().hash());

            let cb_key = WalletEntropy::new_random().nth_generation_spending_key(0);
            let (block_1, _) = make_mock_block(&genesis_block, None, cb_key, rng.random(), network);

            alice.store_block_not_tip(block_1.clone()).await.unwrap();
            assert_eq!(
                genesis_block.hash(),
                alice.chain.tip().hash(),
                "method may not update light state's tip"
            );
            assert_eq!(
                genesis_block.hash(),
                alice.chain.archival_state().get_tip().await.hash(),
                "method may not update archival state's tip"
            );

            alice.set_new_tip(block_1.clone()).await.unwrap();
            assert_correct_global_state(&alice, block_1.clone(), Some(genesis_block), 1, 0).await;
        }

        /// Return a list of (Block, parent) pairs, of length N.
        fn chain_of_blocks_and_parents(network: Network, length: usize) -> Vec<(Block, Block)> {
            let mut rng = rand::rng();
            let cb_key = WalletEntropy::new_random().nth_generation_spending_key(0);
            let mut parent = Block::genesis(network);
            let mut chain = vec![];
            for _ in 0..length {
                let (block, _) = make_mock_block(&parent, None, cb_key, rng.random(), network);
                chain.push((block.clone(), parent.clone()));
                parent = block;
            }

            chain
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn can_jump_to_new_tip_over_blocks_that_were_never_tips() {
            let network = Network::Main;
            let wallet_secret = WalletEntropy::new_random();
            let mut alice = mock_genesis_global_state(
                2,
                wallet_secret.clone(),
                cli_args::Args::default_with_network(network),
            )
            .await;
            let mut alice = alice.global_state_lock.lock_guard_mut().await;

            let a_length = 12;
            let chain_a = chain_of_blocks_and_parents(network, a_length);
            for (block, _) in &chain_a {
                alice.set_new_tip(block.to_owned()).await.unwrap();
            }

            let chain_a_tip = &chain_a[a_length - 1].0;
            let chain_a_tip_parent = &chain_a[a_length - 1].1;
            assert_correct_global_state(
                &alice,
                chain_a_tip.to_owned(),
                Some(chain_a_tip_parent.to_owned()),
                1,
                0,
            )
            .await;

            // Store all blocks from a new chain, except the last, without
            // marking any of them as tips.  Verify no change in tip.
            let b_length = 15;
            let chain_b = chain_of_blocks_and_parents(network, b_length);
            for (block, _) in chain_b.iter().take(b_length - 1) {
                alice.store_block_not_tip(block.clone()).await.unwrap();
            }
            assert_correct_global_state(
                &alice,
                chain_a_tip.to_owned(),
                Some(chain_a_tip_parent.to_owned()),
                2,
                0,
            )
            .await;

            // Set chain B's last block to tip to verify that all the stored
            // blocks from chain B can be used to connect it to LUCA, which in
            // this case is genesis block.
            let chain_b_tip = &chain_b[b_length - 1].0;
            let chain_b_tip_parent = &chain_b[b_length - 1].1;
            alice.set_new_tip(chain_b_tip.to_owned()).await.unwrap();
            assert_correct_global_state(
                &alice,
                chain_b_tip.to_owned(),
                Some(chain_b_tip_parent.to_owned()),
                1,
                0,
            )
            .await;
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn reorganization_with_blocks_that_were_never_tips_n_blocks_deep() {
            // Verify that [GlobalState::store_block_not_tip] stores block
            // correctly, and that [GlobalState::set_new_tip] can be used to
            // build upon blocks stored through the former method.
            let network = Network::Main;
            let genesis_block = Block::genesis(network);
            let wallet_secret = WalletEntropy::new_random();

            for depth in 1..=4 {
                let mut alice = mock_genesis_global_state(
                    2,
                    wallet_secret.clone(),
                    cli_args::Args::default_with_network(network),
                )
                .await;
                let mut alice = alice.global_state_lock.lock_guard_mut().await;
                assert_eq!(genesis_block.hash(), alice.chain.tip().hash());
                let chain_a = chain_of_blocks_and_parents(network, depth);
                let chain_b = chain_of_blocks_and_parents(network, depth);
                let blocks_and_parents = [chain_a, chain_b].concat();
                for (block, _) in &blocks_and_parents {
                    alice.store_block_not_tip(block.clone()).await.unwrap();
                    assert_eq!(
                        genesis_block.hash(),
                        alice.chain.tip().hash(),
                        "method may not update light state's tip, depth = {depth}"
                    );
                    assert_eq!(
                        genesis_block.hash(),
                        alice.chain.archival_state().get_tip().await.hash(),
                        "method may not update archival state's tip, depth = {depth}"
                    );
                }

                // Loop over all blocks and verify that all can be marked as
                // tip, resulting in a consistent, correct state.
                for (block, parent) in &blocks_and_parents {
                    alice.set_new_tip(block.clone()).await.unwrap();
                    assert_correct_global_state(
                        &alice,
                        block.clone(),
                        Some(parent.to_owned()),
                        2,
                        0,
                    )
                    .await;
                }
            }
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn set_new_tip_can_roll_back() {
            // Verify that [GlobalState::set_new_tip] works for rolling back the
            // blockchain to a previous block.
            let network = Network::Main;
            let mut rng = rand::rng();
            let genesis_block = Block::genesis(network);
            let wallet_secret = WalletEntropy::devnet_wallet();
            let spending_key = wallet_secret.nth_generation_spending_key(0);

            let (block_1a, composer_expected_utxos_1a) =
                make_mock_block(&genesis_block, None, spending_key, rng.random(), network);
            let (block_2a, composer_expected_utxos_2a) =
                make_mock_block(&block_1a, None, spending_key, rng.random(), network);
            let (block_3a, composer_expected_utxos_3a) =
                make_mock_block(&block_2a, None, spending_key, rng.random(), network);

            let cli_args = cli_args::Args {
                number_of_mps_per_utxo: 30,
                network,
                ..Default::default()
            };

            for claim_composer_fees in [false, true] {
                let mut global_state_lock =
                    mock_genesis_global_state(2, wallet_secret.clone(), cli_args.clone()).await;
                let mut global_state = global_state_lock.lock_guard_mut().await;

                if claim_composer_fees {
                    global_state
                        .wallet_state
                        .add_expected_utxos(composer_expected_utxos_1a.clone())
                        .await;
                    global_state.set_new_tip(block_1a.clone()).await.unwrap();
                    global_state
                        .wallet_state
                        .add_expected_utxos(composer_expected_utxos_2a.clone())
                        .await;
                    global_state.set_new_tip(block_2a.clone()).await.unwrap();
                    global_state
                        .wallet_state
                        .add_expected_utxos(composer_expected_utxos_3a.clone())
                        .await;
                    global_state.set_new_tip(block_3a.clone()).await.unwrap();
                    global_state
                        .wallet_state
                        .add_expected_utxos(composer_expected_utxos_1a.clone())
                        .await;
                    global_state.set_new_tip(block_1a.clone()).await.unwrap();
                } else {
                    global_state.set_new_tip(block_1a.clone()).await.unwrap();
                    global_state.set_new_tip(block_2a.clone()).await.unwrap();
                    global_state.set_new_tip(block_3a.clone()).await.unwrap();
                    global_state.set_new_tip(block_1a.clone()).await.unwrap();
                }

                let expected_number_of_mutxos = if claim_composer_fees { 3 } else { 1 };

                assert_correct_global_state(
                    &global_state,
                    block_1a.clone(),
                    Some(genesis_block.clone()),
                    1,
                    expected_number_of_mutxos,
                )
                .await;

                // Verify that we can also reorganize with last shared ancestor being
                // the genesis block.
                let (block_1b, _) =
                    make_mock_block(&genesis_block, None, spending_key, random(), network);
                global_state.set_new_tip(block_1b.clone()).await.unwrap();
                assert_correct_global_state(
                    &global_state,
                    block_1b.clone(),
                    Some(genesis_block.clone()),
                    2,
                    1,
                )
                .await;

                // Add many blocks, verify state-validity after each.
                let mut previous_block = block_1b;
                for block_height in 2..60 {
                    let (next_block, composer_expected_utxos) =
                        make_mock_block(&previous_block, None, spending_key, rng.random(), network);
                    global_state
                        .wallet_state
                        .add_expected_utxos(composer_expected_utxos.clone())
                        .await;
                    global_state.set_new_tip(next_block.clone()).await.unwrap();
                    global_state
                        .wallet_state
                        .add_expected_utxos(composer_expected_utxos.clone())
                        .await;
                    global_state.set_new_tip(next_block.clone()).await.unwrap();
                    assert_correct_global_state(
                        &global_state,
                        next_block.clone(),
                        Some(previous_block.clone()),
                        if block_height <= 3 { 2 } else { 1 },
                        2 * (block_height - 1) + 1,
                    )
                    .await;
                    previous_block = next_block;
                }

                // Can roll back to genesis
                global_state
                    .set_new_tip(genesis_block.clone())
                    .await
                    .unwrap();
                assert_correct_global_state(&global_state, genesis_block.clone(), None, 1, 1).await;
            }
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn setting_same_tip_twice_is_allowed() {
            let mut rng = rand::rng();
            let network = Network::Main;
            let wallet_secret = WalletEntropy::devnet_wallet();
            let genesis_block = Block::genesis(network);
            let spend_key = wallet_secret.nth_generation_spending_key(0);

            let (block_1, composer_expected_utxos_1) =
                make_mock_block(&genesis_block, None, spend_key, rng.random(), network);

            for claim_coinbase in [false, true] {
                let mut global_state_lock = mock_genesis_global_state(
                    2,
                    wallet_secret.clone(),
                    cli_args::Args::default_with_network(network),
                )
                .await;
                let mut global_state = global_state_lock.lock_guard_mut().await;

                if claim_coinbase {
                    global_state
                        .wallet_state
                        .add_expected_utxos(composer_expected_utxos_1.clone())
                        .await;
                    global_state.set_new_tip(block_1.clone()).await.unwrap();
                    global_state
                        .wallet_state
                        .add_expected_utxos(composer_expected_utxos_1.clone())
                        .await;
                    global_state.set_new_tip(block_1.clone()).await.unwrap();
                } else {
                    global_state.set_new_tip(block_1.clone()).await.unwrap();
                    global_state.set_new_tip(block_1.clone()).await.unwrap();
                }

                // One more time
                global_state.set_new_tip(block_1.clone()).await.unwrap();

                let expected_num_mutxos = if claim_coinbase { 3 } else { 1 };
                assert_correct_global_state(
                    &global_state,
                    block_1.clone(),
                    Some(genesis_block.clone()),
                    1,
                    expected_num_mutxos,
                )
                .await;
            }
        }
    }

    mod import_blocks_from_directory {

        use neptune_consensus::block::test_helpers::invalid_empty_blocks_with_proof_size;

        use super::*;

        async fn state_with_three_big_mocked_blocks(network: Network) -> GlobalStateLock {
            // Ensure more than one file is used to store blocks.
            const NUM_BLOCKS: usize = 3;
            const BIG_PROOF_LEN: usize = 6_250_000; // ~= 50MB
            let blocks = invalid_empty_blocks_with_proof_size(
                &Block::genesis(network),
                NUM_BLOCKS,
                network,
                BIG_PROOF_LEN,
            );

            let peer_count = 0;
            let mut state = mock_genesis_global_state(
                peer_count,
                WalletEntropy::devnet_wallet(),
                cli_args::Args::default_with_network(network),
            )
            .await;
            {
                let mut state = state.lock_guard_mut().await;
                for block in blocks {
                    state.set_new_tip_internal(block).await.unwrap();
                }
            }

            state
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn validation_fails_on_invalid_blocks() {
            let network = Network::Main;
            let old_state = state_with_three_big_mocked_blocks(network).await;
            let old_state = old_state.lock_guard().await;

            let mut new_state = mock_genesis_global_state(
                0,
                WalletEntropy::devnet_wallet(),
                cli_args::Args::default_with_network(network),
            )
            .await;
            let mut new_state = new_state.lock_guard_mut().await;

            let block_dir = old_state.chain.archival_state().block_dir_path();
            let validate_blocks = true;
            assert!(new_state
                .import_blocks_from_directory(&block_dir, 0, validate_blocks)
                .await
                .is_err());
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn can_restore_state_from_block_directory() {
            let network = Network::Main;
            let old_state = state_with_three_big_mocked_blocks(network).await;
            let old_state = old_state.lock_guard().await;
            assert!(
                old_state.chain.archival_state().num_block_files().await > 1,
                "Test assumption: More than one file must exist"
            );

            // Build the new state from the block directory of old state.
            let mut new_state = mock_genesis_global_state(
                0,
                WalletEntropy::devnet_wallet(),
                cli_args::Args::default_with_network(network),
            )
            .await;
            let mut new_state = new_state.lock_guard_mut().await;

            let block_dir = old_state.chain.archival_state().block_dir_path();
            let validate_blocks = false;
            new_state
                .import_blocks_from_directory(&block_dir, 0, validate_blocks)
                .await
                .unwrap();

            assert_eq!(old_state.chain.tip(), new_state.chain.tip());
            let tip = old_state.chain.tip();
            assert_eq!(*tip, new_state.chain.archival_state().get_tip().await);
            assert_eq!(*tip, old_state.chain.archival_state().get_tip().await);
            assert_eq!(
                old_state
                    .get_wallet_status_for_tip()
                    .await
                    .synced_unspent(None)
                    .collect_vec(),
                new_state
                    .get_wallet_status_for_tip()
                    .await
                    .synced_unspent(None)
                    .collect_vec(),
                "Restored wallet state must agree with original state"
            );
        }
    }

    // note: removed test have_to_specify_change_policy()
    // because ChangePolicy::default() now exists, specifically
    // so callers do NOT have to specify change policy unless
    // they want something different.
    //
    // the default is: RecoverToNextUnusedKey
    //    key-type: symmetric, medium: onchain,

    /// tests that pertain to restoring a wallet from seed-phrase
    /// and comparing onchain vs offchain notification methods.
    mod restore_wallet {
        use num_traits::CheckedSub;

        use super::*;
        use crate::application::loops::mine_loop::create_block_transaction_from;
        use crate::application::loops::mine_loop::TxMergeOrigin;

        /// test scenario: onchain/symmetric.
        /// pass outcome: no funds loss
        ///
        /// test described in [change_exists()]
        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn onchain_symmetric_change_exists() {
            change_exists(UtxoNotificationMedium::OnChain, KeyType::Symmetric).await
        }

        /// test scenario: onchain/generation.
        /// pass outcome: no funds loss
        ///
        /// test described in [change_exists()]
        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn onchain_generation_change_exists() {
            change_exists(UtxoNotificationMedium::OnChain, KeyType::Generation).await
        }

        /// test scenario: offchain/symmetric.
        /// pass outcome: all funds lost!
        ///
        /// test described in [change_exists()]
        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn offchain_symmetric_change_exists() {
            change_exists(UtxoNotificationMedium::OffChain, KeyType::Symmetric).await
        }

        /// test scenario: offchain/generation.
        /// pass outcome: all funds lost!
        ///
        /// test described in [change_exists()]
        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn offchain_generation_change_exists() {
            change_exists(UtxoNotificationMedium::OffChain, KeyType::Generation).await
        }

        /// basic scenario:  alice receives 20 coins in the premine.  7 months
        /// after launch she sends 10 coins to bob, plus 1 coin fee.  alice should
        /// receive change of 9.  Sometime after this block is mined alice's
        /// hard drive crashes and she loses her wallet.  She still has her wallet
        /// seed and uses it to create a new wallet and scan blockchain to recover
        /// funds.  At the end alice checks her wallet balance, which should be
        /// 9.
        ///
        /// note: the pre-mine and 7-months aspects are unimportant.  This test
        /// would have same results if alice were a coinbase recipient instead.
        ///
        /// variations:
        ///   change_notify_medium: alice can choose OnChain or OffChain utxo notification.
        ///   change_key_type:    alice's change key can be Symmetric or Generation
        ///
        /// outcomes:
        ///   onchain/symmetric:    balance: 9.  no funds loss.
        ///   onchain/generation:   balance: 9.  no funds loss.
        ///   offchain/symmetric:   balance: 0. all funds lost!
        ///   offchain/generation:  balance: 0. all funds lost!
        ///
        /// this function expects the above possible outcomes.  ie, it passes when
        /// it encounters those outcomes.
        ///
        /// These outcomes highlight the danger of using off-chain notification.
        /// Even though alice stored her seed safely offline she still loses all her
        /// funds.
        ///
        /// It is important to recognize that alice's hard drive may crash (or
        /// device stolen, etc) at any moment after she sends the transaction.  If
        /// it happens 10 minutes after the transaction its unlikely she would have
        /// a wallet backup.  Or it could happen years after the transaction,
        /// demonstrating that alice's wallet needs to be backed up in perpetuity.
        ///
        /// From this, we conclude that the only way alice could really use offchain
        /// notification safely is if her wallet is stored on some kind of redundant
        /// storage media that is expected to exist in perpetuity.
        ///
        /// Since most people do not have home raid arrays and regular backup
        /// schedules it seems that offchain notifications are best suited for
        /// scenarios where the wallet is stored encrypted on some kind of cloud
        /// storage, whether centralized or decentralized.
        ///
        /// It may also be a business opportunity for hardware vendors to sell
        /// redundant-storage-in-a-box to users that want to use offchain
        /// notification but keep their wallets local.
        async fn change_exists(
            change_notification_medium: UtxoNotificationMedium,
            change_key_type: KeyType,
        ) {
            // setup initial conditions
            let network = Network::Testnet(42);
            let mut rng = StdRng::seed_from_u64(10001);

            let genesis_block = Block::genesis(network);
            let launch = genesis_block.kernel.header.timestamp;
            let seven_months_post_launch = launch + Timestamp::months(7);

            // amounts used in alice-to-bob transaction.
            let alice_to_bob_amount = NativeCurrencyAmount::coins(10);
            let alice_to_bob_fee = NativeCurrencyAmount::coins(1);

            // init global state for alice bob
            let cli_args = cli_args::Args::default_with_network(network);
            let mut alice_state_lock =
                mock_genesis_global_state(3, WalletEntropy::devnet_wallet(), cli_args.clone())
                    .await;
            let mut bob_state_lock = mock_genesis_global_state(
                3,
                WalletEntropy::new_pseudorandom(rng.random()),
                cli_args.clone(),
            )
            .await;
            let charlie_state_lock = mock_genesis_global_state(
                3,
                WalletEntropy::new_pseudorandom(rng.random()),
                cli_args.clone(),
            )
            .await;

            // in bob wallet: create receiving address for bob
            let bob_address = {
                bob_state_lock
                    .lock_guard_mut()
                    .await
                    .wallet_state
                    .next_unused_spending_key(KeyType::Generation)
                    .await
                    .to_address()
            };

            // in alice wallet: send pre-mined funds to bob
            let block_1 = {
                // store and verify alice's initial balance from pre-mine.
                let alice_initial_balance = alice_state_lock
                    .lock_guard()
                    .await
                    .get_wallet_status_for_tip()
                    .await
                    .confirmed_available_balance(
                        genesis_block.header().height,
                        seven_months_post_launch,
                    );
                assert_eq!(alice_initial_balance, NativeCurrencyAmount::coins(20));

                // create change key for alice. change_key_type is a test param.
                let alice_change_key = alice_state_lock
                    .lock_guard_mut()
                    .await
                    .wallet_state
                    .next_unused_spending_key(change_key_type)
                    .await;

                // create an output for bob, worth 20.
                let outputs = vec![(
                    bob_address,
                    alice_to_bob_amount,
                    UtxoNotificationMedium::OnChain,
                )];
                let tx_outputs = alice_state_lock
                    .api()
                    .tx_initiator()
                    .generate_tx_outputs(outputs)
                    .await;
                let outputs_len = tx_outputs.len();

                // create tx.  utxo_notify_method is a test param.
                let config = TxCreationConfig::default()
                    .recover_to_provided_key(Arc::new(alice_change_key), change_notification_medium)
                    .with_prover_capability(TxProvingCapability::SingleProof);
                let block_height = BlockHeight::genesis();
                let consensus_rule_set = ConsensusRuleSet::infer_from(network, block_height);
                let artifacts = alice_state_lock
                    .api()
                    .tx_initiator_internal()
                    .create_transaction(
                        tx_outputs.clone(),
                        alice_to_bob_fee,
                        seven_months_post_launch,
                        config,
                        consensus_rule_set,
                    )
                    .await
                    .unwrap();
                let alice_to_bob_tx = artifacts.transaction;
                assert_eq!(
                    artifacts.details.tx_outputs.len(),
                    outputs_len + 1,
                    "A change Tx-output was expected"
                );

                // Inform alice wallet of any expected incoming utxos.
                // note: no-op when all utxo notifications are sent on-chain.
                let expected_utxo = alice_state_lock
                    .lock_guard()
                    .await
                    .wallet_state
                    .extract_expected_utxos(
                        artifacts.details.tx_outputs.iter(),
                        UtxoNotifier::Myself,
                    );
                alice_state_lock
                    .lock_guard_mut()
                    .await
                    .wallet_state
                    .add_expected_utxos(expected_utxo)
                    .await;

                // the block gets mined.
                // Charlie mines the block so that Alice's wallet is not
                // complicated by composer fees.
                let (block_1_tx, _) = create_block_transaction_from(
                    &genesis_block,
                    charlie_state_lock,
                    seven_months_post_launch,
                    TritonVmProofJobOptions::default_with_network(network),
                    TxMergeOrigin::ExplicitList(vec![Arc::into_inner(alice_to_bob_tx).unwrap()]),
                )
                .await
                .unwrap();
                let (block_1, _) = Block::compose(
                    genesis_block.clone(),
                    block_1_tx,
                    seven_months_post_launch,
                    alice_state_lock
                        .lock_guard()
                        .await
                        .composer_witness(&genesis_block)
                        .await
                        .unwrap(),
                    TritonVmJobQueue::get_instance(),
                    TritonVmProofJobOptions::default_with_network(network),
                )
                .await
                .unwrap();

                // alice's node learns of the new block.
                alice_state_lock
                    .lock_guard_mut()
                    .await
                    .set_new_tip(block_1.clone())
                    .await
                    .unwrap();

                // alice should have 2 monitored utxos.
                assert_eq!(
                    2,
                    alice_state_lock
                    .lock_guard()
                    .await
                        .wallet_state
                        .wallet_db
                        .monitored_utxos()
                        .len().await, "Alice must have 2 UTXOs after block 1: change from transaction, and the spent premine UTXO"
                );

                // Now alice should have a balance of 9.
                // balance = premine - spent = premine - sent - fee = 20 - 10 - 1
                let alice_calculated_balance = alice_initial_balance
                    .checked_sub(&alice_to_bob_amount)
                    .unwrap()
                    .checked_sub(&alice_to_bob_fee)
                    .unwrap();
                assert_eq!(alice_calculated_balance, NativeCurrencyAmount::coins(9));

                assert_eq!(
                    alice_calculated_balance,
                    alice_state_lock
                        .lock_guard()
                        .await
                        .get_wallet_status_for_tip()
                        .await
                        .confirmed_available_balance(
                            block_1.header().height,
                            seven_months_post_launch
                        )
                );

                block_1
            };

            // in bob's wallet
            {
                let mut bob_state_mut = bob_state_lock.lock_guard_mut().await;

                // bob's node adds block1 to the chain.
                bob_state_mut.set_new_tip(block_1.clone()).await.unwrap();

                // Now Bob should have a balance of 10, from Alice
                assert_eq!(
                    alice_to_bob_amount, // 10
                    bob_state_mut
                        .get_wallet_status_for_tip()
                        .await
                        .confirmed_available_balance(
                            block_1.header().height,
                            seven_months_post_launch
                        )
                );
            }

            // some time in the future.  minutes, months, or years...

            // oh no!  alice's hard-drive crashes and she loses her wallet.
            drop(alice_state_lock);

            // Fortunately alice still has her seed that she can restore from.
            {
                // devnet_wallet() stands in for alice's seed.
                let mut alice_restored_state_lock = mock_genesis_global_state(
                    3,
                    WalletEntropy::devnet_wallet(),
                    cli_args::Args::default_with_network(network),
                )
                .await;

                let mut alice_state_mut = alice_restored_state_lock.lock_guard_mut().await;

                // ensure alice's wallet knows about the first key of each type.
                // for a real restore, we should generate perhaps 1000 of each.
                let _ = alice_state_mut
                    .wallet_state
                    .next_unused_spending_key(KeyType::Generation)
                    .await;
                let _ = alice_state_mut
                    .wallet_state
                    .next_unused_spending_key(KeyType::Symmetric)
                    .await;

                // check alice's initial balance after genesis.
                let tip_height = alice_state_mut.chain.tip_height();
                let alice_initial_balance = alice_state_mut
                    .get_wallet_status_for_tip()
                    .await
                    .confirmed_available_balance(tip_height, seven_months_post_launch);

                // lucky alice's wallet begins with 20 balance from premine.
                assert_eq!(alice_initial_balance, NativeCurrencyAmount::coins(20));

                // now alice must replay old blocks.  (there's only one so far)
                alice_state_mut.set_new_tip(block_1.clone()).await.unwrap();

                // Now alice should have a balance of 9.
                // 20 from premine - 11
                let alice_calculated_balance = alice_initial_balance
                    .checked_sub(&alice_to_bob_amount)
                    .unwrap()
                    .checked_sub(&alice_to_bob_fee)
                    .unwrap();

                assert_eq!(alice_calculated_balance, NativeCurrencyAmount::coins(9));

                // For onchain change-notification the balance will be 9.
                // For offchain change-notification, it will be 0.  Funds are lost!!!
                let alice_expected_balance_by_method = match change_notification_medium {
                    UtxoNotificationMedium::OnChain => NativeCurrencyAmount::coins(9),
                    UtxoNotificationMedium::OffChain => NativeCurrencyAmount::coins(0),
                };

                // verify that our on/offchain prediction is correct.
                assert_eq!(
                    alice_expected_balance_by_method,
                    alice_state_mut
                        .get_wallet_status_for_tip()
                        .await
                        .confirmed_available_balance(
                            block_1.header().height,
                            seven_months_post_launch
                        )
                );
            }
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod composer_parameters_tests {
    use neptune_consensus::block::INITIAL_BLOCK_SUBSIDY;
    use neptune_primitives::block_height::BlockHeight;
    use neptune_primitives::network::Network;
    use neptune_primitives::timestamp::Timestamp;
    use neptune_wallet::address::ReceivingAddress;
    use neptune_wallet::coinbase_distribution::CoinbaseDistribution;
    use neptune_wallet::wallet_entropy::WalletEntropy;

    use crate::application::config::cli_args;
    use crate::tests::shared::globalstate::mock_genesis_global_state;
    use crate::tests::shared::mock_genesis_wallet_state;

    #[tokio::test]
    async fn dynamic_overriding_trumps_cli_override() {
        let network = Network::Main;
        let devnet_wallet = WalletEntropy::devnet_wallet();
        let another_wallet = WalletEntropy::new_random();
        let third_wallet = WalletEntropy::new_random();

        let cli_override = cli_args::Args {
            network,
            guesser_fraction: 0.4,
            mining_address: Some(
                third_wallet
                    .composer_fee_key()
                    .to_address()
                    .to_bech32m(network)
                    .unwrap(),
            ),
            ..Default::default()
        };
        let mut dynamic_override =
            mock_genesis_global_state(0, devnet_wallet.clone(), cli_override).await;
        let mut dynamic_override = dynamic_override.lock_guard_mut().await;

        let composition_receiver: ReceivingAddress = another_wallet
            .nth_generation_spending_key(0)
            .to_address()
            .into();
        let overridden_cb_distribution = CoinbaseDistribution::solo(composition_receiver.clone());

        let now = Timestamp::now();
        let coinbase_amount = INITIAL_BLOCK_SUBSIDY;
        let next_height = BlockHeight::genesis().next();
        dynamic_override
            .mining_state
            .set_coinbase_distribution(overridden_cb_distribution);
        let dynamic_overriden_composer_outputs = dynamic_override
            .composer_parameters(next_height)
            .tx_outputs(coinbase_amount, now);

        let another_wallet = mock_genesis_wallet_state(
            another_wallet,
            &cli_args::Args::default_with_network(network),
        )
        .await;
        let third_wallet =
            mock_genesis_wallet_state(third_wallet, &cli_args::Args::default_with_network(network))
                .await;
        for output in dynamic_overriden_composer_outputs.iter() {
            assert!(
                another_wallet.can_unlock(&output.utxo()),
                "Dynamic mining recipient must be able to spend composer reward."
            );
            assert!(
                !third_wallet.can_unlock(&output.utxo()),
                "Mining address set in CLI argument must be overridden by dynamic override."
            );
            assert!(
                !dynamic_override.wallet_state.can_unlock(&output.utxo()),
                "Wallet may not be able to spend composition rewards when composer distribution is overridden."
            );
            assert_eq!(
                composition_receiver.privacy_digest(),
                output.receiver_digest(),
                "Receiver digest of composer output must match that from overridden mining address"
            );
        }
    }

    #[tokio::test]
    async fn composer_parameters_respect_cli_flag_overriding() {
        let network = Network::Main;
        let devnet_wallet = WalletEntropy::devnet_wallet();

        // No override
        let no_override = cli_args::Args {
            network,
            guesser_fraction: 0.4,
            ..Default::default()
        };
        let no_override = mock_genesis_global_state(0, devnet_wallet.clone(), no_override).await;
        let no_override = no_override.lock_guard().await;

        let now = Timestamp::now();
        let coinbase_amount = INITIAL_BLOCK_SUBSIDY;
        let next_height = BlockHeight::genesis().next();

        let no_override_composer_outputs = no_override
            .composer_parameters(next_height)
            .tx_outputs(coinbase_amount, now);
        assert_eq!(
            2,
            no_override_composer_outputs.len(),
            "Default parameters must produce exactly two coinbase outputs"
        );

        for output in no_override_composer_outputs.iter() {
            assert!(
                no_override.wallet_state.can_unlock(&output.utxo()),
                "Wallet must be able to spend composition rewards when explicit mining address is not set."
            );
        }

        // CLI flag override
        let another_wallet = WalletEntropy::new_random();
        let mining_address: ReceivingAddress = another_wallet
            .nth_generation_spending_key(0)
            .to_address()
            .into();
        let another_wallet = mock_genesis_wallet_state(
            another_wallet,
            &cli_args::Args::default_with_network(network),
        )
        .await;
        let cli_override = cli_args::Args {
            network,
            guesser_fraction: 0.4,
            mining_address: Some(mining_address.to_display_bech32m(network).unwrap()),
            ..Default::default()
        };

        let cli_override = mock_genesis_global_state(0, devnet_wallet.clone(), cli_override).await;
        let cli_override = cli_override.lock_guard().await;
        let cli_override_composer_outputs = cli_override
            .composer_parameters(next_height)
            .tx_outputs(coinbase_amount, now);

        for output in cli_override_composer_outputs.iter() {
            assert!(
                another_wallet.can_unlock(&output.utxo()),
                "Mining recipient must be able to unlock composer reward."
            );
            assert!(
                !cli_override.wallet_state.can_unlock(&output.utxo()),
                "Wallet may not be able to spend composition rewards when mining reward address is overridden through a CLI flag."
            );
            assert_eq!(
                mining_address.privacy_digest(),
                output.receiver_digest(),
                "Receiver digest of composer output must match that from overridden mining address"
            );
        }
    }
}
