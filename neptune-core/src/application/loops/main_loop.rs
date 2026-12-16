pub(crate) mod network_event_handler;
pub mod proof_upgrader;

use std::collections::HashMap;
use std::net::IpAddr;
use std::process::Command;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use itertools::Either;
use itertools::Itertools;
use libp2p::PeerId;
use neptune_consensus::block::guesser_receiver_data::GuesserReceiverData;
use neptune_consensus::block::Block;
use neptune_consensus::proof_abstractions::tasm::program::TritonProgram;
use neptune_consensus::proof_abstractions::tasm::program::TritonVmProofJobOptions;
use neptune_consensus::proof_abstractions::triton_vm_job_queue::vm_job_queue;
use neptune_consensus::proof_abstractions::triton_vm_job_queue::TritonVmJobPriority;
use neptune_consensus::proof_abstractions::triton_vm_job_queue::TritonVmJobQueue;
use neptune_consensus::proof_abstractions::tx_proving_capability::TxProvingCapability;
use neptune_consensus::transaction::validity::single_proof::SingleProof;
use neptune_consensus::transaction::Transaction;
use neptune_mempool::mempool_update_job::MempoolUpdateJob;
use neptune_mempool::mempool_update_job_result::MempoolUpdateJobResult;
use neptune_mempool::transaction_kernel_id::Txid;
use neptune_mempool::upgrade_incentive::UpgradeIncentive;
use neptune_mempool::upgrade_priority::UpgradePriority;
use neptune_p2p::peer::handshake_data::HandshakeData;
use neptune_p2p::peer::link_tx_notification::LinkTxNotification;
use neptune_p2p::peer::transaction_notification::TransactionNotification;
use neptune_p2p::peer::BlockRequestBatch;
use neptune_primitives::timestamp::Timestamp;
use proof_upgrader::get_upgrade_task_from_mempool;
use proof_upgrader::UpgradeJob;
use tasm_lib::prelude::Digest;
use tasm_lib::twenty_first::prelude::Mmr;
use tokio::net::TcpListener;
use tokio::select;
use tokio::signal;
use tokio::sync::broadcast;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio::time;
use tokio::time::MissedTickBehavior;
use tracing::debug;
use tracing::error;
use tracing::info;
use tracing::trace;
use tracing::warn;

use crate::application::config::auto_consolidation::ConsolidationTarget;
use crate::application::loops::channel::MainToMiner;
use crate::application::loops::channel::MinerToMain;
use crate::application::loops::channel::RPCServerToMain;
use crate::application::loops::connect_to_peers::answer_peer;
use crate::application::loops::connect_to_peers::precheck_incoming_connection_is_allowed;
use crate::application::loops::main_loop::proof_upgrader::PrimitiveWitnessToProofCollection;
use crate::application::loops::main_loop::proof_upgrader::SEARCH_DEPTH_FOR_BLOCKS_FOR_MS_UPDATE;
use crate::application::loops::peer_loop::channel::MainToPeerTask;
use crate::application::loops::peer_loop::channel::PeerTaskToMain;
use crate::application::loops::sync_loop::channel::BlockRequest;
use crate::application::loops::sync_loop::channel::SyncToMain;
use crate::application::loops::sync_loop::handle::SyncLoopHandle;
use crate::application::loops::sync_loop::SYNC_LOOP_CHANNEL_CAPACITY;
use crate::application::network::channel::NetworkActorCommand;
use crate::application::network::channel::NetworkEvent;
use crate::macros::fn_name;
use crate::macros::log_slow_scope;
use crate::state::light_state_catch_up::LightStateCatchUp;
use crate::state::mining::block_proposal::BlockProposal;
use crate::state::networking_state::SyncAnchor;
use crate::state::sync_status::SyncStatus;
use crate::state::tip_search::TipSearch;
use crate::state::wallet::MAX_DERIVATION_INDEX_BUMP;
use crate::state::GlobalState;
use crate::state::GlobalStateLock;
use crate::NETWORK_ACTOR_EXITED_EXIT_CODE;
use crate::SUCCESS_EXIT_CODE;

const SYNC_REQUEST_INTERVAL: Duration = Duration::from_secs(3);
const MEMPOOL_PRUNE_INTERVAL: Duration = Duration::from_secs(30 * 60);
const MP_RESYNC_INTERVAL: Duration = Duration::from_secs(59);
const PROOF_UPGRADE_INTERVAL: Duration = Duration::from_secs(10);
const EXPECTED_UTXOS_PRUNE_INTERVAL: Duration = Duration::from_secs(19 * 60);

pub(crate) const MAX_NUM_DIGESTS_IN_BATCH_REQUEST: usize = 200;
const TX_UPDATER_CHANNEL_CAPACITY: usize = 1;

/// Wraps a transmission channel.
///
/// To be used for the transmission channel to the miner, because
///  a) the miner might not exist in which case there would be no-one to empty
///     the channel; and
///  b) contrary to other channels, transmission failures here are not critical.
#[derive(Debug)]
struct MainToMinerChannel(Option<mpsc::Sender<MainToMiner>>);

impl MainToMinerChannel {
    /// Send a message to the miner task (if any).
    ///
    /// Do no use the `async` `send` function because it blocks until there
    /// is spare capacity on the channel. Messages to the miner are not
    /// critical so if there is no capacity left, just log an error
    /// message.
    fn send(&self, message: MainToMiner) {
        if let Some(channel) = &self.0 {
            match channel.try_send(message) {
                Ok(()) => (),
                Err(e @ TrySendError::Closed(_)) => {
                    error!("Failed to send message to miner thread:\n{e}")
                }
                Err(TrySendError::Full(message)) => {
                    tracing::warn!("no capacity to send to the miner: {message}")
                }
            }
        }
    }
}

/// MainLoop is the immutable part of the input for the main loop function
#[derive(Debug)]
pub struct MainLoopHandler {
    incoming_peer_listener: TcpListener,
    global_state_lock: GlobalStateLock,

    // note: broadcast::Sender::send() does not block
    main_to_peer_broadcast_tx: broadcast::Sender<MainToPeerTask>,

    // note: mpsc::Sender::send() blocks if channel full.
    // locks should not be held across it.
    peer_task_to_main_tx: mpsc::Sender<PeerTaskToMain>,

    // note: MainToMinerChannel::send() does not block.  might log error.
    main_to_miner_tx: MainToMinerChannel,

    network_command_tx: mpsc::Sender<NetworkActorCommand>,

    peer_task_to_main_rx: mpsc::Receiver<PeerTaskToMain>,
    miner_to_main_rx: mpsc::Receiver<MinerToMain>,
    rpc_server_to_main_rx: mpsc::Receiver<RPCServerToMain>,
    network_event_rx: mpsc::UnboundedReceiver<NetworkEvent>,
    task_handles: Vec<JoinHandle<()>>,
}

/// The mutable part of the main loop function
struct MutableMainLoopState {
    /// A (handle on a) subordinate event loop responsible for rapidly
    /// collecting blocks from peers and delivering them to the main loop in
    /// order.
    maybe_sync_loop: Option<SyncLoopHandle>,

    /// A list of join-handles to spawned tasks.
    task_handles: Vec<JoinHandle<()>>,

    /// A join-handle to a task performing transaction-proof upgrades.
    proof_upgrader_task: Option<JoinHandle<()>>,

    /// A join-handle to a task running the update of the mempool transactions.
    update_mempool_txs_handle: Option<JoinHandle<()>>,

    /// A channel that the task updating mempool transactions can use to
    /// communicate its result.
    update_mempool_receiver: mpsc::Receiver<Vec<MempoolUpdateJobResult>>,
}

impl MutableMainLoopState {
    fn new(task_handles: Vec<JoinHandle<()>>) -> Self {
        let (_dummy_sender, dummy_receiver) =
            mpsc::channel::<Vec<MempoolUpdateJobResult>>(TX_UPDATER_CHANNEL_CAPACITY);
        Self {
            maybe_sync_loop: None,
            task_handles,
            proof_upgrader_task: None,
            update_mempool_txs_handle: None,
            update_mempool_receiver: dummy_receiver,
        }
    }
}

impl MainLoopHandler {
    // todo: find a way to avoid triggering lint
    #[expect(clippy::too_many_arguments)]
    pub(crate) fn new(
        incoming_peer_listener: TcpListener,
        global_state_lock: GlobalStateLock,
        main_to_peer_broadcast_tx: broadcast::Sender<MainToPeerTask>,
        peer_task_to_main_tx: mpsc::Sender<PeerTaskToMain>,
        main_to_miner_tx: mpsc::Sender<MainToMiner>,
        network_command_tx: mpsc::Sender<NetworkActorCommand>,

        peer_task_to_main_rx: mpsc::Receiver<PeerTaskToMain>,
        miner_to_main_rx: mpsc::Receiver<MinerToMain>,
        rpc_server_to_main_rx: mpsc::Receiver<RPCServerToMain>,
        network_event_rx: mpsc::UnboundedReceiver<NetworkEvent>,
        task_handles: Vec<JoinHandle<()>>,
    ) -> Self {
        let maybe_main_to_miner_tx = if global_state_lock.cli().mine() {
            Some(main_to_miner_tx)
        } else {
            None
        };
        Self {
            incoming_peer_listener,
            global_state_lock,
            main_to_miner_tx: MainToMinerChannel(maybe_main_to_miner_tx),
            main_to_peer_broadcast_tx,
            peer_task_to_main_tx,
            network_command_tx,

            peer_task_to_main_rx,
            miner_to_main_rx,
            rpc_server_to_main_rx,
            network_event_rx,

            task_handles,
        }
    }

    pub fn global_state_lock(&mut self) -> GlobalStateLock {
        self.global_state_lock.clone()
    }

    /// Update the mutator set data for a list of mempool transactions. Will
    /// produce transactions with the same proof quality as what was present in
    /// the mempool.
    ///
    /// Does not handle PrimitiveWitness-backed transactions since there is
    /// never a good reason to upgrade those, as they must currently be
    /// in the process of being upgraded to a higher, and thus shreable, proof
    /// form.
    ///
    /// In the case of proof collection, it is not possible to update the
    /// transaction, so the primitive witness is instead used to accomplish
    /// this.
    ///
    /// Sends the result back through the provided channel.
    async fn update_mempool_jobs(
        global_state_lock: GlobalStateLock,
        update_jobs: Vec<MempoolUpdateJob>,
        job_queue: Arc<TritonVmJobQueue>,
        transaction_update_sender: mpsc::Sender<Vec<MempoolUpdateJobResult>>,
        proof_job_options: TritonVmProofJobOptions,
    ) {
        debug!(
            "Attempting to update transaction witnesses of {} transactions",
            update_jobs.len()
        );
        let mut result = vec![];
        for job in update_jobs {
            let txid = job.txid();
            match &job {
                MempoolUpdateJob::ProofCollection(pw_update) => {
                    // Acquire lock, and drop it immediately.
                    let new_pw = global_state_lock
                        .lock_guard()
                        .await
                        .chain
                        .archival_state()
                        .catch_up_primitive_witness(&pw_update.old_primitive_witness)
                        .await;
                    let Some(new_pw) = new_pw else {
                        result.push(MempoolUpdateJobResult::Failure(txid));
                        continue;
                    };
                    let upgraded_tx = match &job {
                        MempoolUpdateJob::ProofCollection(_) => {
                            let pc_job = PrimitiveWitnessToProofCollection {
                                primitive_witness: new_pw.clone(),
                            };
                            let consensus_rule_set =
                                global_state_lock.lock_guard().await.consensus_rule_set();

                            // No locks may be held here!
                            let upgrade_result = pc_job
                                .upgrade(job_queue.clone(), &proof_job_options, consensus_rule_set)
                                .await;
                            match upgrade_result {
                                Ok(upgraded) => upgraded,
                                Err(_) => {
                                    result.push(MempoolUpdateJobResult::Failure(txid));
                                    continue;
                                }
                            }
                        }
                        MempoolUpdateJob::Link { .. } | MempoolUpdateJob::SingleProof { .. } => {
                            unreachable!()
                        }
                    };

                    result.push(MempoolUpdateJobResult::Success {
                        new_primitive_witness: Some(Box::new(new_pw)),
                        new_transaction: Box::new(upgraded_tx),
                    });
                }
                MempoolUpdateJob::Link { old_link_tx } => {
                    let inputs = old_link_tx
                        .kernel
                        .kernel
                        .inputs
                        .iter()
                        .map(|removal_record| removal_record.absolute_indices)
                        .collect::<Vec<_>>();
                    // Acquire lock, and drop it immediately.
                    let msa_lookup_result = global_state_lock
                        .lock_guard()
                        .await
                        .chain
                        .archival_state()
                        .catch_up_to_tip(
                            old_link_tx.kernel.kernel.mutator_set_hash,
                            &inputs,
                            SEARCH_DEPTH_FOR_BLOCKS_FOR_MS_UPDATE,
                        )
                        .await;
                    let Some((old_msa, catch_up)) = msa_lookup_result else {
                        result.push(MempoolUpdateJobResult::Failure(txid));
                        continue;
                    };

                    let consensus_rule_set =
                        global_state_lock.lock_guard().await.consensus_rule_set();
                    let single_proof_digest = SingleProof::new(consensus_rule_set).hash();

                    // No locks may be held here!
                    let update_result = old_link_tx
                        .as_ref()
                        .clone()
                        .new_with_updated_mutator_set_records(
                            &old_msa,
                            &catch_up,
                            single_proof_digest,
                            job_queue.clone(),
                            proof_job_options.clone(),
                        )
                        .await;
                    let Ok(new_link_tx) = update_result else {
                        result.push(MempoolUpdateJobResult::Failure(txid));
                        continue;
                    };

                    result.push(MempoolUpdateJobResult::SuccessLink {
                        new_link_tx: Box::new(new_link_tx),
                    });
                }
                MempoolUpdateJob::SingleProof {
                    old_kernel,
                    old_single_proof,
                } => {
                    let upgrade_incentive = UpgradeIncentive::Critical;
                    let Ok(update_job) = global_state_lock
                        .lock_guard()
                        .await
                        .update_single_proof_job(
                            old_kernel.as_ref().to_owned(),
                            old_single_proof.to_owned(),
                            upgrade_incentive,
                        )
                        .await
                    else {
                        result.push(MempoolUpdateJobResult::Failure(txid));
                        continue;
                    };

                    // No locks may be held here!
                    let upgrade_result = update_job
                        .upgrade(job_queue.clone(), proof_job_options.clone())
                        .await;
                    let Ok(updated_tx) = upgrade_result else {
                        result.push(MempoolUpdateJobResult::Failure(txid));
                        continue;
                    };

                    result.push(MempoolUpdateJobResult::Success {
                        new_primitive_witness: None,
                        new_transaction: Box::new(updated_tx),
                    });
                }
            }
        }

        transaction_update_sender
            .send(result)
            .await
            .expect("Receiver for updated txs in main loop must still exist");
    }

    /// Handles a list of transactions whose witness data has been updated to be
    /// valid under a new mutator set.
    async fn handle_updated_mempool_txs(&mut self, update_results: Vec<MempoolUpdateJobResult>) {
        {
            let mut state = self.global_state_lock.lock_guard_mut().await;
            for update_result in &update_results {
                match update_result {
                    MempoolUpdateJobResult::Failure(txkid) => {
                        warn!(
                            "Failed to update transaction {txkid} to be valid under new mutator \
                        set. Removing from the mempool."
                        );
                        state.mempool_remove(*txkid).await
                    }
                    MempoolUpdateJobResult::Success {
                        new_primitive_witness,
                        new_transaction,
                    } => {
                        let txid = new_transaction.kernel.txid();
                        info!("Updated transaction {txid} to be valid under new mutator set");

                        // First update the primitive-witness data associated with the transaction,
                        // then insert the new transaction into the mempool. This ensures that the
                        // primitive-witness is as up-to-date as possible in case it has to be
                        // updated again later.
                        if let Some(new_pw) = new_primitive_witness {
                            state
                                .mempool_update_primitive_witness(txid, *new_pw.to_owned())
                                .await;
                        }
                        state
                            .mempool_insert(*new_transaction.to_owned(), UpgradePriority::Critical)
                            .await;
                    }
                    MempoolUpdateJobResult::SuccessLink { new_link_tx } => {
                        let txid = new_link_tx.txid();
                        info!("Updated link transaction {txid} to be valid under new mutator set");

                        state
                            .mempool_insert_link(
                                new_link_tx.as_ref().to_owned(),
                                UpgradePriority::Critical,
                            )
                            .await;
                    }
                }
            }
        }

        // Then notify all peers about shareable transactions.
        let mut num_notifications_sent = 0;
        for updated in update_results {
            match updated {
                MempoolUpdateJobResult::Success {
                    new_transaction, ..
                } => {
                    if let Ok(pmsg) = new_transaction.as_ref().try_into() {
                        let pmsg = MainToPeerTask::TransactionNotification(pmsg);
                        self.main_to_peer_broadcast(pmsg);
                        num_notifications_sent += 1;
                    }
                }
                MempoolUpdateJobResult::SuccessLink { new_link_tx } => {
                    if let Ok(pmsg) = new_link_tx.as_ref().try_into() {
                        let pmsg = MainToPeerTask::LinkTxNotification(pmsg);
                        self.main_to_peer_broadcast(pmsg);
                        num_notifications_sent += 1;
                    }
                }
                MempoolUpdateJobResult::Failure(_) => {}
            }
        }
        if num_notifications_sent > 0 {
            info!("Broadcast {num_notifications_sent} transaction-notifications for Updated transactions.");
        }

        // Tell miner that it can now continue either composing or guessing.
        self.main_to_miner_tx.send(MainToMiner::Continue);
    }

    /// Invoke the external program that runs whenever the tip changes, if one
    /// such is set.
    ///
    /// Halts the entire application if the declared program could not be
    /// started but does not wait for the program to finish and does thus not
    /// check the exit code of the spawned process. Programs are guaranteed to
    /// spawned in the order that the new tips are set. So in the case of a
    /// reorganization, the block height will fall compared to the previous
    /// invocation.
    fn spawn_block_notify_command(block_notify: &Option<String>, block_hash: Digest) {
        if let Some(block_notify) = block_notify {
            let cmd = block_notify.to_owned();
            let cmd = cmd.replace("%s", &block_hash.to_hex());

            debug!("Invoking block notify cmd:\"{cmd}\"");
            let args = cmd.split(' ').collect_vec();
            trace!("args[0]=\"{}\"", args[0]);
            trace!("args[1..]=[{}]", args[1..].iter().join(","));
            let child = Command::new(args[0])
                .args(&args[1..])
                .stdin(Stdio::null()) // detach from our stdin
                .stdout(Stdio::null()) // discard output
                .stderr(Stdio::null()) // discard errors
                .spawn()
                .unwrap_or_else(|e| {
                    error!("Failed to start external program \"{cmd}\": {e}");
                    std::process::exit(1);
                });

            // Don't wait on `child`, just drop it:
            drop(child);
        }
    }

    /// Process a block whose PoW solution was solved by this client (or an
    /// external program) and has not been seen by the rest of the network yet.
    ///
    /// Shares block with all connected peers, updates own state, and updates
    /// any mempool transactions to be valid under this new block.
    ///
    /// Caller is responsible for both block validity and that the provided
    /// block has a valid PoW solution. Otherwise, the new state will be
    /// invalid.
    ///
    /// Locking:
    ///  * acquires `global_state_lock` for read and write
    async fn handle_self_guessed_block(
        &mut self,
        main_loop_state: &mut MutableMainLoopState,
        new_block: Box<Block>,
    ) -> Result<()> {
        let new_block_hash = new_block.hash();

        // clone block in advance, so lock is held less time.
        let new_block_clone = (*new_block).clone();

        // important!  the is_canonical check and set_new_tip() need to be an
        // atomic operation, ie called within the same write-lock acquisition.
        //
        // this avoids a race condition where block B and C are both more
        // canonical than A, but B is more than C, yet C replaces B because it
        // was only checked against A.
        //
        // we release the lock as quickly as possible.
        let update_jobs = {
            let mut gsm = self.global_state_lock.lock_guard_mut().await;

            // bail out if incoming block is not more canonical than present tip.
            if !gsm.incoming_block_is_more_canonical(&new_block) || !gsm.can_connect(&new_block) {
                drop(gsm); // drop lock right away before send.
                warn!("Got new block from miner that was not child of tip. Discarding.");
                self.main_to_miner_tx.send(MainToMiner::Continue);
                return Ok(());
            }

            let update_jobs = gsm.set_new_tip(new_block_clone).await?;
            gsm.flush_databases().await?;
            update_jobs
        };

        // Share block with peers right away.
        let pmsg = MainToPeerTask::Block(new_block);
        self.main_to_peer_broadcast(pmsg);

        Self::spawn_block_notify_command(
            &self.global_state_lock.cli().block_notify,
            new_block_hash,
        );

        info!("Locally-mined block is new tip: {new_block_hash:x}");
        info!("broadcasting new block to peers");

        self.spawn_mempool_txs_update_job(main_loop_state, update_jobs);

        Ok(())
    }

    /// Locking:
    ///   * acquires `global_state_lock` for write
    async fn handle_miner_task_message(
        &mut self,
        msg: MinerToMain,
        main_loop_state: &mut MutableMainLoopState,
    ) -> Result<Option<i32>> {
        match msg {
            MinerToMain::NewBlockFound(new_block_info) => {
                log_slow_scope!(fn_name!() + "::MinerToMain::NewBlockFound");

                let new_block = new_block_info.block;

                info!("Miner found new block: {}", new_block.kernel.header.height);
                self.handle_self_guessed_block(main_loop_state, new_block)
                    .await?;
            }
            MinerToMain::BlockProposal(boxed_proposal) => {
                let (block, expected_utxos) = *boxed_proposal;

                // If block proposal from miner does not build on current tip,
                // don't broadcast it. This check covers reorgs as well.
                let current_tip = self
                    .global_state_lock
                    .lock_guard()
                    .await
                    .chain
                    .tip()
                    .clone();
                if block.header().prev_block_digest != current_tip.hash() {
                    warn!(
                        "Got block proposal from miner that does not build on current tip. \
                           Rejecting. If this happens a lot, then maybe this machine is too \
                           slow to competitively compose blocks. Consider running the client only \
                           with the guesser flag set and not the compose flag."
                    );
                    self.main_to_miner_tx.send(MainToMiner::Continue);
                    return Ok(None);
                }

                // Ensure proposal validity before sharing
                if !block
                    .is_valid(
                        &current_tip,
                        block.header().timestamp,
                        self.global_state_lock.cli().network,
                    )
                    .await
                {
                    error!("Own block proposal invalid. This should not happen.");
                    self.main_to_miner_tx.send(MainToMiner::Continue);
                    return Ok(None);
                }

                {
                    // Use block proposal and add expected UTXOs from this
                    // proposal. Do this before sharing so we always have the
                    // proposal when peers request it.
                    let mut state = self.global_state_lock.lock_guard_mut().await;
                    state.mining_state.block_proposal =
                        BlockProposal::own_proposal(block.clone(), expected_utxos.clone());
                    state.wallet_state.add_expected_utxos(expected_utxos).await;
                }

                // Share on network!
                if !self.global_state_lock.cli().secret_compositions {
                    let pmsg = MainToPeerTask::BlockProposalNotification((&block).into());
                    info!("Sharing block proposal with connected peers.");
                    self.main_to_peer_broadcast(pmsg);
                }

                // Indicate to miner that block proposal was successfully
                // received by main-loop.
                self.main_to_miner_tx.send(MainToMiner::Continue);
            }
            MinerToMain::Shutdown(exit_code) => {
                return Ok(Some(exit_code));
            }
        }

        Ok(None)
    }

    /// Locking:
    ///   * acquires `global_state_lock` for write
    async fn handle_peer_task_message(
        &mut self,
        msg: PeerTaskToMain,
        main_loop_state: &mut MutableMainLoopState,
    ) -> Result<()> {
        debug!("Received {} from a peer task", msg.get_type());
        match msg {
            PeerTaskToMain::NewBlocks(blocks) => {
                log_slow_scope!(fn_name!() + "::PeerTaskToMain::NewBlocks");

                let block_hashes = blocks.iter().map(|x| x.hash()).collect_vec();
                let last_block = blocks.last().unwrap().to_owned();

                // Track the list of "update" jobs that should be performed
                // after a new tip is set. Using hashmap deduplicates the jobs
                // in case multiple incoming blocks trigger the same mempool
                // transaction to be updated multiple times.
                let update_jobs = {
                    // Double-check canonicity.
                    // The peer tasks also check this condition. However, there
                    // is a potential for race conditions that would otherwise
                    // lead to duplicate work.
                    let mut global_state_mut = self.global_state_lock.lock_guard_mut().await;
                    let new_canonical =
                        global_state_mut.incoming_block_is_more_canonical(&last_block);
                    if !new_canonical {
                        // Incoming blocks can be non-canonical, namely if they
                        // come in via the sync loop. But the sync loop has a
                        // dedicated message for this purpose, TipSuccessor.
                        // This message handler should not be concerned with
                        // sync mode, and so it should reject non-canonical
                        // blocks.
                        return Ok(());
                    }

                    // The tip can have changed since the peer task found the
                    // parent of the first block.
                    if !global_state_mut.can_connect(&blocks[0]) {
                        warn!("Ignoring blocks from peer whose parent is no longer known.");
                        return Ok(());
                    }

                    info!(
                        "Block {} from peer is new canonical tip: {:x}",
                        last_block.header().height,
                        last_block.hash(),
                    );
                    if global_state_mut.cli().compose || global_state_mut.cli().guess {
                        let block_subsidy = Block::block_subsidy(last_block.header().height);
                        let guesser_fee = last_block.body().transaction_kernel.fee;
                        let guesser_fee_fraction =
                            guesser_fee.to_nau_f64() / block_subsidy.to_nau_f64();
                        info!(
                            "Block subsidy: {block_subsidy} / guesser fee: {guesser_fee} ({}%)",
                            100.0 * guesser_fee_fraction
                        );
                    }

                    // Update status, unless more blocks must be downloaded.
                    let last_height = last_block.header().height;
                    let catch_up = global_state_mut.net.light_state_catch_up.as_ref();
                    if catch_up.is_none_or(|catch_up| catch_up.target_height() <= last_height) {
                        global_state_mut.net.sync_status = SyncStatus::Synced;
                    }

                    // Ask miner to stop work until state update is completed
                    self.main_to_miner_tx.send(MainToMiner::WaitForContinue);

                    // No need to worry about sync mode as it cannot be active
                    // when this message handler is. If sync mode is active,
                    // blocks are sent to the main loop through dedicated
                    // message, NewSyncBlock.

                    let mut update_jobs: HashMap<_, _> = HashMap::new();
                    for new_block in blocks {
                        debug!(
                            "Storing block {:x} in database. Height: {}, Mined: {}",
                            new_block.hash(),
                            new_block.kernel.header.height,
                            new_block.kernel.header.timestamp.standard_format()
                        );

                        let update_jobs_ = global_state_mut.set_new_tip(new_block).await?;

                        update_jobs.extend(
                            update_jobs_
                                .into_iter()
                                .map(|update_job| (update_job.txid(), update_job)),
                        );
                    }

                    global_state_mut.flush_databases().await?;

                    update_jobs
                };

                // Inform all peers about new block
                let pmsg = MainToPeerTask::Block(Box::new(last_block.clone()));
                self.main_to_peer_broadcast(pmsg);

                for block_hash in block_hashes {
                    Self::spawn_block_notify_command(
                        &self.global_state_lock.cli().block_notify,
                        block_hash,
                    );
                }

                // Spawn task to handle mempool tx-updating after new blocks.
                let update_jobs = update_jobs.into_values().collect_vec();
                self.spawn_mempool_txs_update_job(main_loop_state, update_jobs);

                let (consolidate, maybe_consolidation_address, num_inputs, accept_lustrations) = {
                    let settings = self.global_state_lock.cli().auto_consolidate();
                    let (cons, cons_addr) = match settings.policy {
                        ConsolidationTarget::Inactive => (false, None),
                        ConsolidationTarget::ActiveDynamic => (true, None),
                        ConsolidationTarget::ActiveFixed { address } => (true, Some(address)),
                    };

                    (
                        cons,
                        cons_addr,
                        settings.num_inputs,
                        settings.accept_lustrations,
                    )
                };

                let is_catching_up = self.continue_catching_up().await;
                if consolidate && !is_catching_up {
                    let timestamp = Timestamp::now();
                    let mut tx_initiator = self.global_state_lock().api_mut().tx_initiator();
                    tokio::task::spawn(async move {
                        let _ = tx_initiator
                            .consolidate(
                                num_inputs as usize,
                                maybe_consolidation_address,
                                timestamp,
                                accept_lustrations,
                            )
                            .await
                            .inspect_err(|err| warn!("{err}"));
                    });
                }

                // Inform miner about new block.
                self.main_to_miner_tx.send(MainToMiner::NewBlock);
            }
            PeerTaskToMain::AddPeerMaxBlockHeight {
                peer_id,
                peer_address,
                claimed_height,
                claimed_cumulative_pow,
                claimed_block_mmra,
                claimed_tip_header,
                claimed_block_digest,
            } => {
                log_slow_scope!(fn_name!() + "::PeerTaskToMain::AddPeerMaxBlockHeight");

                // If we are already in sync mode, do nothing.
                if main_loop_state.maybe_sync_loop.is_some() {
                    return Ok(());
                }

                // Check if synchronization mode should be activated. Sync mode
                // is entered into if claimed accumulated proof-of-work number
                // exceeds that of our own tip and if the height difference is
                // positive and beyond a threshold value.
                let mut global_state_mut = self.global_state_lock.lock_guard_mut().await;
                if global_state_mut.sync_mode_criterion(claimed_height, claimed_cumulative_pow)
                    && global_state_mut.net.sync_anchor.as_ref().is_none()
                {
                    info!(
                        "Starting sync loop because peer {} indicates tip height {}; cumulative pow: {:?}",
                        peer_address, claimed_height, claimed_cumulative_pow
                    );

                    // Set sync anchor.
                    global_state_mut.net.sync_anchor = Some(SyncAnchor::new(
                        claimed_cumulative_pow,
                        claimed_block_mmra,
                        *claimed_tip_header,
                        claimed_block_digest,
                    ));

                    // Clone info from global state and release write lock ASAP.
                    let network = global_state_mut.cli().network;
                    let current_height = global_state_mut.chain.tip_height();
                    let resume_please = !global_state_mut.cli().no_resume_sync;
                    let sync_dir = global_state_mut.cli().sync_dir.clone();
                    drop(global_state_mut);
                    let peer_map = self.global_state_lock.peers().snapshot();

                    // Create sync loop with handle.
                    let genesis_block = Block::genesis(network);
                    let mut sync_loop = SyncLoopHandle::new(
                        genesis_block,
                        claimed_height,
                        network,
                        resume_please,
                        sync_dir,
                    )
                    .await;
                    sync_loop.start();

                    // Tell sync loop about all known peers.
                    sync_loop.send_add_peer(peer_id).await;
                    for (peer, _) in peer_map.iter().take(SYNC_LOOP_CHANNEL_CAPACITY) {
                        if *peer != peer_id {
                            sync_loop.send_add_peer(*peer).await;
                        }
                    }

                    // Store sync loop handle
                    main_loop_state.maybe_sync_loop = Some(sync_loop);

                    // Pause miner.
                    self.main_to_miner_tx.send(MainToMiner::StartSyncing);

                    // Ask the peer about their block at the height of our own
                    // tip. Either the peer is on the same fork as us and is
                    // just further ahead; or else the peer is on a different
                    // fork altogether. In the former case we can safely
                    // fast-forward to the current tip and this will happen
                    // automatically when the response to this question comes
                    // in. In the latter case we need to run a bisection search
                    // to find LUCA, and that happens as a side effect of the
                    // sync loop querying random blocks. When those random
                    // blocks come in, we fast-forward if we can.
                    if !current_height.is_genesis() {
                        self.main_to_peer_broadcast(MainToPeerTask::RequestBlockByHeight {
                            target_peer: peer_id,
                            height: current_height,
                        });
                    }
                }
            }
            PeerTaskToMain::NewPeer(peer_id) => {
                if let Some(sync_loop) = &main_loop_state.maybe_sync_loop {
                    sync_loop.send_add_peer(peer_id).await;
                }
            }
            PeerTaskToMain::DroppedPeer(peer_id) => {
                if let Some(sync_loop) = &main_loop_state.maybe_sync_loop {
                    sync_loop.send_remove_peer(peer_id).await;
                }
                self.restart_tip_search_after_loss_of(peer_id).await;
                if self.stop_catching_up_with(peer_id).await {
                    // Learn which other peers are ahead.
                    self.main_to_peer_broadcast(MainToPeerTask::RequestBlockNotification);
                }
            }
            PeerTaskToMain::CannotConnectToTipOf(peer_id) => {
                self.stop_catching_up_with(peer_id).await;
                self.maybe_start_tip_search().await;
            }
            PeerTaskToMain::ArchivalMutatorSetRefused(peer_id) => {
                self.restart_tip_search_after_loss_of(peer_id).await;
            }
            PeerTaskToMain::Transaction(pt2m_transaction) => {
                log_slow_scope!(fn_name!() + "::PeerTaskToMain::Transaction");

                debug!(
                    "`peer_loop` received following transaction from peer. {} inputs, {} outputs. Synced to mutator set hash: {}",
                    pt2m_transaction.transaction.kernel.inputs.len(),
                    pt2m_transaction.transaction.kernel.outputs.len(),
                    pt2m_transaction.transaction.kernel.mutator_set_hash
                );

                {
                    let mut global_state_mut = self.global_state_lock.lock_guard_mut().await;
                    if pt2m_transaction.confirmable_for_block != global_state_mut.chain.tip().hash()
                    {
                        warn!("main loop got unmined transaction with bad mutator set data, discarding transaction");
                        return Ok(());
                    }

                    global_state_mut
                        .mempool_insert(
                            pt2m_transaction.transaction.to_owned(),
                            UpgradePriority::Irrelevant,
                        )
                        .await;
                }

                let is_nop = pt2m_transaction.transaction.kernel.inputs.is_empty()
                    && pt2m_transaction.transaction.kernel.outputs.is_empty()
                    && pt2m_transaction.transaction.kernel.announcements.is_empty();
                if !is_nop {
                    // if meaningful, send notification to peers
                    let transaction_notification: TransactionNotification =
                        (&pt2m_transaction.transaction).try_into()?;

                    let pmsg = MainToPeerTask::TransactionNotification(transaction_notification);
                    self.main_to_peer_broadcast(pmsg);
                }
            }
            PeerTaskToMain::LinkTx(link_tx) => {
                log_slow_scope!(fn_name!() + "::PeerTaskToMain::LinkTx");

                debug!(
                    "`peer_loop` received link transaction from peer. {} confirmed inputs, \
                     {} thruputs, {} outputs. Synced to mutator set hash: {}",
                    link_tx.link_tx.kernel.kernel.inputs.len(),
                    link_tx.link_tx.kernel.thruputs.len(),
                    link_tx.link_tx.kernel.kernel.outputs.len(),
                    link_tx.link_tx.kernel.kernel.mutator_set_hash
                );

                {
                    let mut global_state_mut = self.global_state_lock.lock_guard_mut().await;
                    if link_tx.confirmable_for_block != global_state_mut.chain.tip().hash() {
                        warn!(
                            "main loop got link transaction with bad mutator set data, \
                             discarding transaction"
                        );
                        return Ok(());
                    }

                    global_state_mut
                        .mempool_insert_link(
                            link_tx.link_tx.to_owned(),
                            UpgradePriority::Irrelevant,
                        )
                        .await;
                }

                let link_tx_notification: LinkTxNotification = (&link_tx.link_tx).try_into()?;
                let pmsg = MainToPeerTask::LinkTxNotification(link_tx_notification);
                self.main_to_peer_broadcast(pmsg);
            }
            PeerTaskToMain::BlockProposal(block) => {
                log_slow_scope!(fn_name!() + "::PeerTaskToMain::BlockProposal");

                debug!("main loop received block proposal from peer loop");

                // If the block proposal confirms a transaction we initiated,
                // let the user know.
                let num_own_txs_confirmed = self
                    .global_state_lock
                    .lock_guard()
                    .await
                    .mempool()
                    .own_transactions_confirmed_by_block(block.as_ref())
                    .len();
                if num_own_txs_confirmed > 0 {
                    info!("Block proposal confirms {num_own_txs_confirmed} own transactions.");
                }

                // Due to race-conditions, we need to verify that this
                // block proposal is still the immediate child of tip. If it is,
                // and it has a higher guesser fee than what we're currently
                // working on, then we switch to this, and notify the miner to
                // mine on this new block. We don't need to verify the block's
                // validity, since that was done in peer loop.
                // To ensure atomicity, a write-lock must be held over global
                // state while we check if this proposal is favorable.
                let guesser_reward = block
                    .body()
                    .total_guesser_reward()
                    .expect("block received by main loop must have guesser reward");
                let should_inform_own_miner = {
                    let mut global_state_mut = self.global_state_lock.lock_guard_mut().await;
                    let verdict = global_state_mut.favor_incoming_block_proposal(
                        block.header().prev_block_digest,
                        guesser_reward,
                    );
                    if let Err(reject_reason) = verdict {
                        warn!("main loop got unfavorable block proposal. Reason: {reject_reason}");
                        return Ok(());
                    }

                    global_state_mut.mining_state.block_proposal =
                        BlockProposal::foreign_proposal(*block.clone());

                    global_state_mut.block_proposal_warrants_guess_restart(&block)
                };

                // Notify all peers of the block proposal we just accepted. Do
                // this regardless of the difference in guesser fee relative to
                // the previous proposal (as long as it is positive).
                let pmsg = MainToPeerTask::BlockProposalNotification((&*block).into());
                self.main_to_peer_broadcast(pmsg);

                if should_inform_own_miner {
                    if self.global_state_lock.cli().guess {
                        let height = block.header().height;
                        info!(
                            "Received new favorable block proposal: Height {height}, \
                         guesser_reward: {guesser_reward}"
                        );
                    } else {
                        debug!("Received new favorable block proposal");
                    }
                    self.main_to_miner_tx.send(MainToMiner::NewBlockProposal);
                }
            }
            PeerTaskToMain::NewSyncTarget(new_target) => {
                if let Some(sync_loop) = &mut main_loop_state.maybe_sync_loop {
                    // Double-check new leadership status. Race condition.
                    let header = *new_target.header();
                    let height = header.height;
                    let block_hash = new_target.hash();
                    if sync_loop.target_height().next() == height {
                        sync_loop.send_new_target(new_target).await;
                        if let Some(sync_anchor) = self
                            .global_state_lock
                            .lock_guard_mut()
                            .await
                            .net
                            .sync_anchor
                            .as_mut()
                        {
                            sync_anchor.catch_up(header, block_hash);
                        } else {
                            error!("Sync mode active but sync anchor not set. The two should always be in sync.");
                        }
                    }
                }
            }
            PeerTaskToMain::NewSyncBlock(block, peer, auth_path) => {
                if let Some(sync_loop) = &main_loop_state.maybe_sync_loop {
                    // If we already know this block and it is on the canonical
                    // chain, then we can fast-forward the sync; we are only
                    // interested in downloading blocks that come after.
                    let block_digest = block.hash();
                    let is_known_and_canonical = {
                        let state = self.global_state_lock.lock_guard().await;
                        let have_block = state
                            .chain
                            .archival_state()
                            .block_is_stored(block_digest)
                            .await;
                        have_block
                            && state
                                .chain
                                .archival_state()
                                .block_belongs_to_canonical_chain(block_digest)
                                .await
                    };

                    if is_known_and_canonical {
                        info!("Fast-forwarding sync to block {}.", block.header().height);
                        sync_loop.send_fast_forward_block(block).await;
                    } else {
                        sync_loop.send_block(block, peer, auth_path);
                    }
                }
            }
            PeerTaskToMain::SyncCoverage(synchronization_bit_mask, socket_addr) => {
                if let Some(sync_loop) = &main_loop_state.maybe_sync_loop {
                    sync_loop.send_sync_coverage(socket_addr, synchronization_bit_mask);
                }
            }
            PeerTaskToMain::PeerWantsSyncBlock(peer, height, requester_anchor) => {
                if let Some(sync_loop) = &main_loop_state.maybe_sync_loop {
                    sync_loop.send_try_fetch_block(peer, height, requester_anchor);
                }
            }
            PeerTaskToMain::Ban(malicious_peer_id) => {
                // Forward the request. The NetworkActor is the one to enforce
                // the ban.
                if let Err(e) = self
                    .network_command_tx
                    .send(NetworkActorCommand::Ban(Either::Left(malicious_peer_id)))
                    .await
                {
                    error!("Cannot send message to NetworkActor: {e}.");
                }
            }
            PeerTaskToMain::TipCandidate(peer_id, candidate) => {
                self.maybe_start_catching_up(peer_id, &candidate.block)
                    .await;

                let (target_peer, block_hash, block_height, msa_after) = {
                    let mut state = self.global_state_lock.lock_guard_mut().await;
                    let own_work = state.chain.tip().header().cumulative_proof_of_work;
                    let chosen = state
                        .net
                        .tip_search
                        .as_mut()
                        .and_then(|tip_search| tip_search.offer(peer_id, *candidate));
                    let Some((target_peer, chosen)) = chosen else {
                        return Ok(());
                    };

                    if chosen.block.header().cumulative_proof_of_work <= own_work {
                        info!("Found no block with more work than the own tip.");
                        state.net.tip_search = None;
                        return Ok(());
                    }

                    let block_hash = chosen.block.hash();

                    let msa_after = chosen
                        .block
                        .mutator_set_accumulator_after()
                        .expect("Valid block must have a mutator set after");

                    (
                        target_peer,
                        block_hash,
                        chosen.block.header().height,
                        msa_after,
                    )
                };
                info!("Found a block to start from: {block_hash:x} of height {block_height}",);

                self.main_to_peer_broadcast(MainToPeerTask::RequestArchivalMutatorSet {
                    target_peer,
                    block_hash,
                    msa_after,
                });
            }
            PeerTaskToMain::ArchivalMutatorSet(block_hash) => {
                {
                    let mut state = self.global_state_lock.lock_guard_mut().await;
                    if !state.adopt_tip_chosen_by_search(block_hash).await? {
                        debug!("No search for a tip chose block {block_hash:x}. Not adopting it.");
                        return Ok(());
                    }

                    info!(
                        "Adopted block {block_hash:x} of height {} as tip",
                        state.chain.tip_height()
                    );
                    state.net.sync_status = SyncStatus::Synced;
                    state.flush_databases().await?;
                }

                self.main_to_miner_tx.send(MainToMiner::NewBlock);

                // Get the blocks that were found during the download.
                self.main_to_peer_broadcast(MainToPeerTask::RequestBlockNotification);
            }
        }

        Ok(())
    }

    /// Start downloading the blocks between the own tip and the peer's, if this
    /// is a light node that is far behind. The peer's tip must be valid.
    async fn maybe_start_catching_up(&mut self, peer: PeerId, peer_tip: &Block) {
        let now = Timestamp::now();
        {
            let mut state = self.global_state_lock.lock_guard_mut().await;
            let header = peer_tip.header();
            if !state.should_catch_up_with(header.height, header.cumulative_proof_of_work, now) {
                return;
            }

            info!(
                "Catching up with peer {peer}, from block {} to {}",
                state.chain.tip_height(),
                header.height
            );
            let mut anchor = peer_tip.body().block_mmr_accumulator.clone();
            anchor.append(peer_tip.hash());
            state.net.light_state_catch_up = Some(LightStateCatchUp {
                peer,
                anchor,
                requested_at: now,
            });
            state.net.sync_status = SyncStatus::Unknown;
        }

        self.continue_catching_up().await;
    }

    /// Request the next blocks if the node is catching up with a peer, or stop
    /// catching up if the peer's tip is reached.
    ///
    /// Returns whether blocks were requested.
    async fn continue_catching_up(&mut self) -> bool {
        let next = {
            let mut state = self.global_state_lock.lock_guard_mut().await;
            let own_height = state.chain.tip_height();
            let known_blocks = state.chain.recent_mutator_sets().block_hashes();
            let Some(catch_up) = state.net.light_state_catch_up.as_mut() else {
                return false;
            };

            let num_missing = catch_up.target_height() - own_height;
            if num_missing <= 0 {
                info!("Caught up with peer {}", catch_up.peer);
                state.net.light_state_catch_up = None;
                None
            } else {
                // The peer refuses to send blocks that the anchor does not
                // contain.
                catch_up.requested_at = Timestamp::now();
                let request = BlockRequestBatch {
                    known_blocks,
                    max_response_len: usize::try_from(num_missing).unwrap_or(usize::MAX),
                    anchor: catch_up.anchor.clone(),
                };
                Some((catch_up.peer, request))
            }
        };

        let Some((target_peer, request)) = next else {
            // Get the blocks that were found in the meantime.
            self.main_to_peer_broadcast(MainToPeerTask::RequestBlockNotification);
            return false;
        };

        self.main_to_peer_broadcast(MainToPeerTask::RequestBlockBatch {
            target_peer,
            request,
        });

        true
    }

    /// Stop catching up if it is with the given peer. Returns whether it was.
    async fn stop_catching_up_with(&mut self, peer: PeerId) -> bool {
        let mut state = self.global_state_lock.lock_guard_mut().await;
        let is_with_peer = state
            .net
            .light_state_catch_up
            .as_ref()
            .is_some_and(|catch_up| catch_up.peer == peer);
        if is_with_peer {
            warn!("Peer {peer} no longer provides the blocks needed to catch up.");
            state.net.light_state_catch_up = None;
        }

        is_with_peer
    }

    /// Search for a new block to start from, unless one is chosen already or the
    /// node is catching up with a peer.
    async fn maybe_start_tip_search(&mut self) {
        {
            let mut state = self.global_state_lock.lock_guard_mut().await;
            let is_catching_up = state.is_catching_up(Timestamp::now());

            // One peer suffices, as only a block with more work than the own
            // tip is adopted.
            let tip_search = &mut state.net.tip_search;
            let is_chosen = tip_search.as_ref().is_some_and(|s| s.chosen().is_some());
            if is_catching_up || is_chosen {
                return;
            }
            tip_search.get_or_insert_with(|| TipSearch::new(1));
        }

        info!("Cannot connect to a chain with more work. Asking all peers for their tips.");
        self.main_to_peer_broadcast(MainToPeerTask::RequestTip);
    }

    /// Restart the search for a tip, if there is one and its best candidate is
    /// from the given peer, which can not provide the archival mutator set.
    async fn restart_tip_search_after_loss_of(&mut self, peer_id: PeerId) {
        let is_restarted = {
            let mut state = self.global_state_lock.lock_guard_mut().await;
            state
                .net
                .tip_search
                .as_mut()
                .is_some_and(|tip_search| tip_search.restart_if_best_is_from(peer_id))
        };
        if is_restarted {
            info!("Cannot start from the tip of {peer_id}. Asking all peers for their tips.");
            self.main_to_peer_broadcast(MainToPeerTask::RequestTip);
        }
    }

    /// Scheduled task for upgrading the proofs of transactions in the mempool.
    ///
    /// Will either perform a merge of two transactions supported with single
    /// proofs, or will upgrade a transaction proof of the type
    /// `ProofCollection` to `SingleProof`.
    ///
    /// All proving takes place in a spawned task such that it doesn't block
    /// the main loop. The MutableMainLoopState gets the JoinHandle of the
    /// spawned upgrade task such that its status can be expected.
    async fn proof_upgrader(&mut self, main_loop_state: &mut MutableMainLoopState) -> Result<()> {
        fn attempt_upgrade(
            global_state: &GlobalState,
            main_loop_state: &MutableMainLoopState,
        ) -> bool {
            let previous_upgrade_task_is_still_running = main_loop_state
                .proof_upgrader_task
                .as_ref()
                .is_some_and(|x| !x.is_finished());
            let vm_job_queue = vm_job_queue();
            let num_queue_jobs = vm_job_queue.num_queued_jobs();
            let busy = num_queue_jobs > 1;

            if busy {
                warn!("Not starting any proof upgrading because of {num_queue_jobs} queue jobs.");
            }

            global_state.cli().tx_proof_upgrading
                && !busy
                && global_state.net.sync_anchor.is_none()
                && global_state.proving_capability() == TxProvingCapability::SingleProof
                && !previous_upgrade_task_is_still_running
        }

        trace!("Running proof upgrader scheduled task");

        // Check if it's time to run the proof-upgrader, and if we're capable
        // of upgrading a transaction proof.
        let upgrade_candidate = {
            let global_state = self.global_state_lock.lock_guard().await;
            if !attempt_upgrade(&global_state, main_loop_state) {
                trace!("Not attempting upgrade.");
                return Ok(());
            }

            debug!("Attempting to run transaction-proof-upgrade");

            // Find a candidate for proof upgrade
            let Some(upgrade_candidate) = get_upgrade_task_from_mempool(&global_state).await else {
                debug!("Found no transaction-proof to upgrade");
                return Ok(());
            };

            upgrade_candidate
        };

        info!(
            "Attempting to upgrade transaction proofs of: {}",
            upgrade_candidate.affected_txids().iter().join("; ")
        );

        // Perform the upgrade, if we're not using the prover for anything else,
        // like mining, or proving our own transaction. Running the prover takes
        // a long time (minutes), so we spawn a task for this such that we do
        // not block the main loop.
        let vm_job_queue = vm_job_queue();

        let global_state_lock_clone = self.global_state_lock.clone();
        let main_to_peer_broadcast_tx_clone = self.main_to_peer_broadcast_tx.clone();
        let proof_upgrader_task = tokio::task::spawn(async move {
            upgrade_candidate
                .handle_upgrade(
                    vm_job_queue,
                    global_state_lock_clone,
                    main_to_peer_broadcast_tx_clone,
                )
                .await
        });

        main_loop_state.proof_upgrader_task = Some(proof_upgrader_task);

        Ok(())
    }

    /// Post-processing when new block has arrived. Spawn a task to update
    /// transactions in the mempool. Only when the spawned task has completed,
    /// should the miner continue.
    fn spawn_mempool_txs_update_job(
        &self,
        main_loop_state: &mut MutableMainLoopState,
        update_jobs: Vec<MempoolUpdateJob>,
    ) {
        let vm_job_queue = vm_job_queue();
        let num_queued_job = vm_job_queue.num_queued_jobs();

        // Don't do anything if there are already too many jobs in the queue.
        // A later block will hopefully update the transaction in question, or
        // the current-running job will self correct.
        if num_queued_job > 3 {
            warn!(
                "Not updating mempool txs since job queue \
                   already contains {num_queued_job} jobs"
            );
            return;
        }

        if let Some(handle) = main_loop_state.update_mempool_txs_handle.take() {
            handle.abort();
        }

        let (update_sender, update_receiver) =
            mpsc::channel::<Vec<MempoolUpdateJobResult>>(TX_UPDATER_CHANNEL_CAPACITY);

        // note: if this task is cancelled, the job will continue
        // because TritonVmJobOptions::cancel_job_rx is None.
        // see how compose_task handles cancellation in mine_loop.
        let job_options = self
            .global_state_lock
            .cli()
            .proof_job_options(TritonVmJobPriority::Highest);
        let global_state_lock = self.global_state_lock.clone();
        main_loop_state.update_mempool_txs_handle = Some(tokio::task::spawn(async move {
            Self::update_mempool_jobs(
                global_state_lock,
                update_jobs,
                vm_job_queue.clone(),
                update_sender,
                job_options,
            )
            .await
        }));
        main_loop_state.update_mempool_receiver = update_receiver;
    }

    pub async fn run(&mut self) -> Result<i32> {
        info!("Starting main loop");

        let task_handles = std::mem::take(&mut self.task_handles);

        // Handle incoming connections, messages from peer tasks, and messages from the mining task
        let mut main_loop_state = MutableMainLoopState::new(task_handles);

        // Set up various timers.
        //
        // The `MissedTickBehavior::Delay` is appropriate for tasks that don't
        // do anything meaningful if executed in quick succession. For example,
        // pruning stale information immediately after pruning stale information
        // is almost certainly a no-op.
        // Similarly, tasks performing network operations (e.g., peer discovery)
        // should probably not try to “catch up” if some ticks were missed.

        let mut block_sync_interval = time::interval(SYNC_REQUEST_INTERVAL);
        block_sync_interval.set_missed_tick_behavior(MissedTickBehavior::Delay);

        let mut mempool_cleanup_interval = time::interval(MEMPOOL_PRUNE_INTERVAL);
        mempool_cleanup_interval.set_missed_tick_behavior(MissedTickBehavior::Delay);

        let mut utxo_notification_cleanup_interval = time::interval(EXPECTED_UTXOS_PRUNE_INTERVAL);
        utxo_notification_cleanup_interval.set_missed_tick_behavior(MissedTickBehavior::Delay);

        let mut mp_resync_interval = time::interval(MP_RESYNC_INTERVAL);
        mp_resync_interval.set_missed_tick_behavior(MissedTickBehavior::Delay);

        let mut tx_proof_upgrade_interval = time::interval(PROOF_UPGRADE_INTERVAL);
        tx_proof_upgrade_interval.set_missed_tick_behavior(MissedTickBehavior::Delay);

        // Spawn tasks to monitor for SIGTERM, SIGINT, and SIGQUIT. These
        // signals are only used on Unix systems.
        let (tx_term, mut rx_term) = mpsc::channel::<()>(2);
        let (tx_int, mut rx_int) = mpsc::channel::<()>(2);
        let (tx_quit, mut rx_quit) = mpsc::channel::<()>(2);
        #[cfg(unix)]
        {
            use tokio::signal::unix::signal;
            use tokio::signal::unix::SignalKind;

            // Monitor for SIGTERM
            let mut sigterm = signal(SignalKind::terminate())?;
            tokio::task::spawn(async move {
                if sigterm.recv().await.is_some() {
                    info!("Received SIGTERM");
                    tx_term.send(()).await.unwrap();
                }
            });

            // Monitor for SIGINT
            let mut sigint = signal(SignalKind::interrupt())?;
            tokio::task::spawn(async move {
                if sigint.recv().await.is_some() {
                    info!("Received SIGINT");
                    tx_int.send(()).await.unwrap();
                }
            });

            // Monitor for SIGQUIT
            let mut sigquit = signal(SignalKind::quit())?;
            tokio::task::spawn(async move {
                if sigquit.recv().await.is_some() {
                    info!("Received SIGQUIT");
                    tx_quit.send(()).await.unwrap();
                }
            });
        }

        #[cfg(not(unix))]
        drop((tx_term, tx_int, tx_quit));

        // Use a semaphore to limit number of incoming connections. Should only be
        // relevant as a countermeasure against a DOS. Each incoming connection
        // must acquire a permit. If none is free, the below call to `acquire_owned`
        // will only be resolved when an incoming connection is closed. This
        // value is set much higher than the configured max number of peers since it's
        // only intended to be used in case of heavy DOS.
        let incoming_connections_limit = Arc::new(Semaphore::new(
            self.global_state_lock.cli().max_num_peers * 2 + 4,
        ));

        let exit_code: i32 = loop {
            select! {
                Ok(()) = signal::ctrl_c() => {
                    info!("Detected Ctrl+c signal.");
                    break SUCCESS_EXIT_CODE;
                }

                // Monitor for SIGTERM, SIGINT, and SIGQUIT.
                Some(_) = rx_term.recv() => {
                    info!("Detected SIGTERM signal.");
                    break SUCCESS_EXIT_CODE;
                }
                Some(_) = rx_int.recv() => {
                    info!("Detected SIGINT signal.");
                    break SUCCESS_EXIT_CODE;
                }
                Some(_) = rx_quit.recv() => {
                    info!("Detected SIGQUIT signal.");
                    break SUCCESS_EXIT_CODE;
                }

                // Handle incoming connections from peer
                Ok((stream, peer_address)) = self.incoming_peer_listener.accept() => {
                    let ip = peer_address.ip();
                    if !precheck_incoming_connection_is_allowed(self.global_state_lock.cli(), ip) {
                        continue;
                    }

                    // Is this IP banned through database entry?
                    let peer_banned = self.global_state_lock.peers().stored_standing(ip).await.is_some_and(|x| x.is_bad());
                    if peer_banned {
                        debug!("Banned peer {ip} attempted incoming connection. Hanging up.");
                        continue;
                    }

                    // Bump semaphore counter for incoming connections. Should
                    // be done after the precheck to prevent unnecessary
                    // acquisitions.
                    let timeout = Duration::from_secs(self.global_state_lock.cli().handshake_timeout.into());
                    let permit = time::timeout(timeout, incoming_connections_limit.clone().acquire_owned()).await;
                    let Ok(permit) = permit else {
                        warn!("Too many incoming connections to handle. Dropping incoming connection from {ip}.");
                        continue;
                    };

                    let permit = permit?;

                    let state = self.global_state_lock.lock_guard().await;
                    let main_to_peer_broadcast_rx_clone: broadcast::Receiver<MainToPeerTask> = self.main_to_peer_broadcast_tx.subscribe();
                    let peer_task_to_main_tx_clone: mpsc::Sender<PeerTaskToMain> = self.peer_task_to_main_tx.clone();
                    let own_handshake_data: HandshakeData = state.get_own_handshakedata();
                    let global_state_lock = self.global_state_lock.clone(); // bump arc refcount.
                    let incoming_peer_task_handle = tokio::task::spawn(async move {
                        // Permit is passed to answer_peer and released after handshake,
                        // not when the connection closes. This prevents semaphore
                        // starvation attacks.
                        match answer_peer(
                            stream,
                            global_state_lock,
                            peer_address,
                            main_to_peer_broadcast_rx_clone,
                            peer_task_to_main_tx_clone,
                            own_handshake_data,
                            Some(permit),
                        ).await {
                            Ok(()) => (),
                            Err(err) => debug!("Got result: {:?}", err),
                        }
                    });
                    main_loop_state.task_handles.push(incoming_peer_task_handle);
                    main_loop_state.task_handles.retain(|th| !th.is_finished());
                }

                // Handle messages from peer tasks
                Some(msg) = self.peer_task_to_main_rx.recv() => {
                    debug!("Received message sent to main task.");
                    self.handle_peer_task_message(
                        msg,
                        &mut main_loop_state,
                    )
                    .await?
                }

                // Handle messages from miner task
                Some(main_message) = self.miner_to_main_rx.recv() => {
                    let exit_code = self.handle_miner_task_message(main_message, &mut main_loop_state).await?;

                    if let Some(exit_code) = exit_code {
                        break exit_code;
                    }

                }

                // Handle messages from the network actor
                maybe_network_event = self.network_event_rx.recv() => {
                    let Some(network_event) = maybe_network_event else {
                        // The sender lives in the network actor. So a closed
                        // channel means the network actor task has exited.
                        // Without it, no libp2p peer can be dialed or received.
                        // So exit application instead of continuing in a
                        // severely degraded state.
                        error!("Network actor has exited. Shutting down.");
                        break NETWORK_ACTOR_EXITED_EXIT_CODE;
                    };

                    debug!("Received message from network actor.");
                    self.handle_network_event(network_event, &mut main_loop_state)?;
                }

                // Handle the completion of mempool tx-update jobs after new block.
                Some(ms_updated_transactions) = main_loop_state.update_mempool_receiver.recv() => {
                    self.handle_updated_mempool_txs(ms_updated_transactions).await;
                }

                // Handle messages from rpc server task
                Some(rpc_server_message) = self.rpc_server_to_main_rx.recv() => {
                    let shutdown_after_execution = self.handle_rpc_server_message(rpc_server_message, &mut main_loop_state).await?;
                    if shutdown_after_execution {
                        break SUCCESS_EXIT_CODE
                    }
                }

                // Handle messages from the sync loop (if one exists)
                Some(sync_loop_msg) = SyncLoopHandle::maybe_recv(&mut main_loop_state.maybe_sync_loop) => {
                    let Some(sync_loop) = main_loop_state.maybe_sync_loop else {
                        error!("Received message from non-existent sync loop.");
                        continue;
                    };
                    main_loop_state.maybe_sync_loop = self.handle_sync_loop_message(sync_loop_msg, sync_loop).await;
                }

                // Clean up mempool: remove stale / too old transactions
                _ = mempool_cleanup_interval.tick() => {
                    log_slow_scope!(fn_name!() + "::select::mempool_cleanup_interval");

                    debug!("Timer: mempool-cleaner job");
                    self
                        .global_state_lock
                        .lock_guard_mut()
                        .await
                        .mempool_prune_stale_transactions()
                        .await;
                }

                // Clean up incoming UTXO notifications: remove stale / too old
                // UTXO notifications from pool
                _ = utxo_notification_cleanup_interval.tick() => {
                    log_slow_scope!(fn_name!() + "::select::utxo_notification_cleanup_interval");

                    debug!("Timer: UTXO notification pool cleanup job");

                    // Danger: possible loss of funds.
                    //
                    // See description of prune_stale_expected_utxos().
                    //
                    // This call is disabled until such time as a thorough
                    // evaluation and perhaps reimplementation determines that
                    // it can be called safely without possible loss of funds.
                    // self.global_state_lock.lock_mut(|s| s.wallet_state.prune_stale_expected_utxos()).await;
                }

                // Handle membership proof resynchronization
                _ = mp_resync_interval.tick() => {
                    log_slow_scope!(fn_name!() + "::select::mp_resync_interval");

                    debug!("Timer: Membership proof resync job");
                    self.global_state_lock.resync_membership_proofs().await?;
                }

                // run the proof upgrader. The callee checks if proof upgrading
                // should be done.
                _ = tx_proof_upgrade_interval.tick() => {
                    log_slow_scope!(fn_name!() + "::select::tx_proof_upgrade_interval");

                    trace!("Timer: tx-proof-upgrader");
                    self.proof_upgrader(&mut main_loop_state).await?;
                }

            }
        };

        self.graceful_shutdown(
            main_loop_state.task_handles,
            main_loop_state.maybe_sync_loop,
        )
        .await?;
        info!("Shutdown completed.");

        Ok(exit_code)
    }

    /// Broadcast own transaction. Perform an upgrade of the proof if the
    /// transaction cannot immediately be shared.
    fn broadcast_own_transaction(&mut self, transaction: &Transaction) {
        // Is this a transaction we can share with peers? If so, share
        // it immediately.
        if let Ok(notification) = transaction.try_into() {
            let pmsg = MainToPeerTask::TransactionNotification(notification);
            self.main_to_peer_broadcast(pmsg);
        } else {
            // Otherwise, upgrade its proof quality.
            let primitive_witness = transaction.proof.clone().into_primitive_witness();

            let vm_job_queue = vm_job_queue();

            let proving_capability = self.global_state_lock.cli().proving_capability();
            let upgrade_job =
                UpgradeJob::from_primitive_witness(proving_capability, primitive_witness);

            // handle_upgrade() broadcasts to peers on success.
            let global_state_lock_clone = self.global_state_lock.clone();
            let main_to_peer_broadcast_tx_clone = self.main_to_peer_broadcast_tx.clone();
            let _proof_upgrader_task = tokio::task::spawn(async move {
                upgrade_job
                    .handle_upgrade(
                        vm_job_queue.clone(),
                        global_state_lock_clone,
                        main_to_peer_broadcast_tx_clone,
                    )
                    .await
            });
        }
    }

    /// Handle messages from the RPC server. Returns `true` iff the client should shut down
    /// after handling this message.
    async fn handle_rpc_server_message(
        &mut self,
        msg: RPCServerToMain,
        main_loop_state: &mut MutableMainLoopState,
    ) -> Result<bool> {
        match msg {
            RPCServerToMain::BroadcastOwnLinkTx(link_tx) => {
                debug!(
                    "`main` received link transaction from RPC server. {} confirmed inputs, \
                     {} thruputs, {} outputs. Synced to mutator set hash: {}",
                    link_tx.kernel.kernel.inputs.len(),
                    link_tx.kernel.thruputs.len(),
                    link_tx.kernel.kernel.outputs.len(),
                    link_tx.kernel.kernel.mutator_set_hash
                );

                // Only proof-backed link transactions can be shared; the
                // conversion fails for witness-backed ones, which must never
                // leave the node.
                match link_tx.as_ref().try_into() {
                    Ok(notification) => {
                        let pmsg = MainToPeerTask::LinkTxNotification(notification);
                        self.main_to_peer_broadcast(pmsg);
                    }
                    Err(e) => {
                        warn!("Refusing to broadcast link transaction: {e}");
                    }
                }

                Ok(false)
            }
            RPCServerToMain::BroadcastOwnTx(transaction) => {
                debug!(
                            "`main` received following transaction from RPC Server. {} inputs, {} outputs. Synced to mutator set hash: {}",
                            transaction.kernel.inputs.len(),
                            transaction.kernel.outputs.len(),
                            transaction.kernel.mutator_set_hash
                        );

                self.broadcast_own_transaction(transaction.as_ref());

                Ok(false)
            }
            RPCServerToMain::RecordAndBroadcastOwnTx {
                transaction,
                increment_change_key_counter,
            } => {
                debug!("main loop receiver self-initiated primitive witness.");

                if increment_change_key_counter {
                    let _next_key = self
                        .global_state_lock()
                        .lock_guard_mut()
                        .await
                        .wallet_state
                        .increment_change_key_counter()
                        .await;
                }

                self.global_state_lock()
                    .record_own_transaction(&transaction)
                    .await
                    .expect("Transaction must be accepted as valid");

                self.broadcast_own_transaction(&transaction.transaction);

                Ok(false)
            }
            RPCServerToMain::PerformTxProofUpgrade(upgrade_job) => {
                let vm_job_queue = vm_job_queue();
                let global_state_lock_clone = self.global_state_lock.clone();
                let main_to_peer_broadcast_tx_clone = self.main_to_peer_broadcast_tx.clone();
                info!(
                    "Attempting to upgrade transactions: {}",
                    upgrade_job.affected_txids().iter().join(", ")
                );
                tokio::task::spawn(async move {
                    upgrade_job
                        .handle_upgrade(
                            vm_job_queue,
                            global_state_lock_clone,
                            main_to_peer_broadcast_tx_clone,
                        )
                        .await
                });

                Ok(false)
            }
            RPCServerToMain::BroadcastMempoolTransactions => {
                info!("Broadcasting transaction notifications for all shareable transactions in mempool");

                let mut notifications = vec![];
                {
                    let state = self.global_state_lock.lock_guard().await;
                    for (txid, _) in state.mempool().fee_density_iter() {
                        // Since a read-lock is held over global state, the
                        // transaction must exist in the mempool.
                        let tx = state
                            .mempool()
                            .get(txid)
                            .expect("Transaction from iter must exist in mempool");
                        if tx.proof.is_witness() {
                            debug!("Not sharing PrimitiveWitness-backed transaction; this would leak secret keys!");
                            continue;
                        }
                        let notification = TransactionNotification::try_from(tx);
                        match notification {
                            Ok(notification) => {
                                let pmsg = MainToPeerTask::TransactionNotification(notification);
                                notifications.push(pmsg);
                            }
                            Err(error) => {
                                warn!("{error}");
                            }
                        };
                    }
                }

                for notification in notifications {
                    self.main_to_peer_broadcast(notification);
                }

                Ok(false)
            }
            RPCServerToMain::SetTipToStoredBlock(digest) => {
                info!("setting tip to {digest:x}");

                let block_notify = self.global_state_lock.cli().block_notify.clone();
                let res = self
                    .global_state_lock()
                    .lock_guard_mut()
                    .await
                    .set_tip_to_stored_block(digest)
                    .await;
                match res {
                    Ok(_) => Self::spawn_block_notify_command(&block_notify, digest),
                    Err(e) => error!("Failed to set tip to {digest:x}: {e}"),
                };

                Ok(false)
            }
            RPCServerToMain::BroadcastBlockProposal => {
                let pmsg = self
                    .global_state_lock
                    .lock_guard()
                    .await
                    .mining_state
                    .block_proposal
                    .map(|proposal| MainToPeerTask::BlockProposalNotification(proposal.into()));
                if let Some(pmsg) = pmsg {
                    info!("Broadcasting block proposal notification to all peers.");
                    self.main_to_peer_broadcast(pmsg);
                } else {
                    info!("Was asked to broadcast block proposal but none is known.");
                }

                Ok(false)
            }
            RPCServerToMain::ClearMempool => {
                info!("Clearing mempool");
                self.global_state_lock
                    .lock_guard_mut()
                    .await
                    .mempool_clear()
                    .await;

                Ok(false)
            }
            RPCServerToMain::ProofOfWorkSolution(new_block) => {
                info!("Handling PoW solution from RPC call");

                self.handle_self_guessed_block(main_loop_state, new_block)
                    .await?;
                Ok(false)
            }
            RPCServerToMain::PauseMiner => {
                info!("Received RPC request to stop miner");

                self.main_to_miner_tx.send(MainToMiner::StopMining);
                Ok(false)
            }
            RPCServerToMain::RestartMiner => {
                info!("Received RPC request to start miner");
                self.main_to_miner_tx.send(MainToMiner::StartMining);
                Ok(false)
            }
            RPCServerToMain::Shutdown => {
                info!("Received RPC shutdown request.");

                // shut down
                Ok(true)
            }
            RPCServerToMain::BroadcastThirdPartyTx(transaction) => {
                let notification: Option<TransactionNotification> =
                    transaction.as_ref().try_into().ok();

                {
                    let mut state = self.global_state_lock.lock_guard_mut().await;

                    state
                        .mempool_insert(*transaction, UpgradePriority::Critical)
                        .await;
                }

                // If transaction can be shared, do so.
                if let Some(notification) = notification {
                    let pmsg = MainToPeerTask::TransactionNotification(notification);
                    self.main_to_peer_broadcast(pmsg);
                }

                Ok(false)
            }
            RPCServerToMain::ClaimUtxo(claim_data) => {
                info!("Registering UTXO claim data");

                log_slow_scope!(fn_name!() + "::RPCServerToMain::ClaimUtxo");

                self.global_state_lock
                    .lock_guard_mut()
                    .await
                    .wallet_state
                    .claim_utxo(*claim_data)
                    .await
                    .expect("Wallet must be able to process UTXO claim data");

                Ok(false)
            }
            RPCServerToMain::RescanAnnounced { first, last, keys } => {
                info!("Rescanning block range {first}..={last} for announced UTXOs");

                // Holds a write-lock over global state, so problematic if it
                // takes too long.
                log_slow_scope!(fn_name!() + "::RPCServerToMain::RescanAnnounced");

                let mut global_state_lock = self.global_state_lock.clone();
                tokio::task::spawn(async move {
                    let mut state = global_state_lock.lock_guard_mut().await;
                    let res = state.rescan_announced_incoming(keys, first, last).await;

                    if let Err(err) = res {
                        error!("{err}");
                    }

                    // Scan for expenditures to ensure wallet doesn't
                    // erroneously count some new UTXOs as unspent.
                    let res_outgoing = state.rescan_outgoing().await;

                    if let Err(err) = res_outgoing {
                        error!("{err}");
                    } else {
                        info!("Completed rescan successfully");
                    }
                });

                Ok(false)
            }
            RPCServerToMain::RescanExpected { first, last } => {
                info!("Rescanning block range {first}..={last} for expected UTXOs");

                // Holds a write-lock over global state, so problematic if it
                // takes too long.
                log_slow_scope!(fn_name!() + "::RPCServerToMain::RescanExpected");

                let mut global_state_lock = self.global_state_lock.clone();
                tokio::task::spawn(async move {
                    let mut state = global_state_lock.lock_guard_mut().await;
                    let _ = state.rescan_expected_incoming(first, last).await;

                    // Scan for expenditures to ensure wallet doesn't
                    // erroneously count some new UTXOs as unspent.
                    let res_outgoing = state.rescan_outgoing().await;

                    if let Err(err) = res_outgoing {
                        error!("{err}");
                    } else {
                        info!("Completed rescan successfully");
                    }
                });

                Ok(false)
            }
            RPCServerToMain::RescanOutgoing => {
                info!("Rescanning all monitored UTXOs for spent UTXOs");

                // Holds a write-lock over global state, so problematic if it
                // takes too long.
                log_slow_scope!(fn_name!() + "::RPCServerToMain::RescanOutgoing");

                let mut global_state_lock = self.global_state_lock.clone();
                tokio::task::spawn(async move {
                    let mut state = global_state_lock.lock_guard_mut().await;
                    let res = state.rescan_outgoing().await;

                    if let Err(err) = res {
                        error!("{err}");
                    } else {
                        info!("Completed rescan successfully");
                    }
                });

                Ok(false)
            }
            RPCServerToMain::RescanGuesserRewards { first, last } => {
                info!("Rescanning block range {first}..={last} for guesser reward UTXOs");

                // Holds a write-lock over global state, so problematic if it
                // takes too long.
                log_slow_scope!(fn_name!() + "::RPCServerToMain::RescanGuesserRewards");

                let mut global_state_lock = self.global_state_lock.clone();
                tokio::task::spawn(async move {
                    // Derive each known key's guesser data and unlocking preimage
                    // while holding only a read lock, so the write lock below
                    // covers just the database rescan.
                    let known_guessers: HashMap<GuesserReceiverData, Digest> = global_state_lock
                        .lock_guard()
                        .await
                        .wallet_state
                        .get_all_known_spending_keys()
                        .map(|key| (key.guesser_receiver_data(), key.privacy_preimage()))
                        .collect();
                    let mut state = global_state_lock.lock_guard_mut().await;
                    let _ = state
                        .rescan_guesser_rewards(first, last, &known_guessers)
                        .await;

                    // Scan for expenditures to ensure wallet doesn't
                    // erroneously count some new UTXOs as unspent.
                    let res_outgoing = state.rescan_outgoing().await;

                    if let Err(err) = res_outgoing {
                        error!("{err}");
                    } else {
                        info!("Completed rescan successfully");
                    }
                });

                Ok(false)
            }
            RPCServerToMain::Ban(multiaddr) => {
                log_slow_scope!(fn_name!() + "::RPCServerToMain::Ban");

                // Try get `PeerId` from peer map. Success indicates we are
                // currently connected to them.
                let mut maybe_network_command = None;
                let mut maybe_peer_message: Option<MainToPeerTask> = None;

                let connected_peer_id =
                    self.global_state_lock()
                        .peers()
                        .with_connected_mut(|connected| {
                            let (peer_id, peer_info) = connected
                                .iter_mut()
                                .find(|(_peer_id, peer_info)| peer_info.address() == multiaddr)?;
                            peer_info.standing.standing = -peer_info.standing.peer_tolerance;
                            Some(*peer_id)
                        });
                if let Some(peer_id) = connected_peer_id {
                    // Send `Ban` command to NetworkActor.
                    info!("Banning peer by PeerId {peer_id}.");
                    maybe_network_command = Some(NetworkActorCommand::Ban(Either::Left(peer_id)));

                    // Disconnect.
                    maybe_peer_message = Some(MainToPeerTask::Disconnect(peer_id));
                } else if let Some(ip_addr) = multiaddr.iter().find_map(|protocol| match protocol {
                    libp2p::multiaddr::Protocol::Ip4(ipv4_addr) => Some(IpAddr::V4(ipv4_addr)),
                    libp2p::multiaddr::Protocol::Ip6(ipv6_addr) => Some(IpAddr::V6(ipv6_addr)),
                    _ => None,
                }) {
                    // Send `Ban` command to NetworkActor.
                    info!("Banning peer by IP {ip_addr}.");
                    maybe_network_command = Some(NetworkActorCommand::Ban(Either::Right(ip_addr)));
                } else {
                    warn!("Cannot ban peer: failed to extract PeerId and IP address. Nothing to hammer.");
                };

                // Now that the lock is dropped, we can send messages without
                // risk of heart attack.
                if let Some(ban_command) = maybe_network_command {
                    if let Err(e) = self.network_command_tx.send(ban_command).await {
                        error!("Cannot send Ban message to NetworkActor: {e}.");
                    }
                }
                if let Some(peer_message) = maybe_peer_message {
                    if let Err(e) = self.main_to_peer_broadcast_tx.send(peer_message) {
                        error!("Cannot send Disconnect message to peer loop: {e}.");
                    }
                }
                Ok(false)
            }
            RPCServerToMain::Unban(multiaddr) => {
                log_slow_scope!(fn_name!() + "::RPCServerToMain::Unban");

                if let Some(ip_addr) = multiaddr.iter().find_map(|protocol| match protocol {
                    libp2p::multiaddr::Protocol::Ip4(ipv4_addr) => Some(IpAddr::V4(ipv4_addr)),
                    libp2p::multiaddr::Protocol::Ip6(ipv6_addr) => Some(IpAddr::V6(ipv6_addr)),
                    _ => None,
                }) {
                    // Send Unban command to NetworkActor
                    if let Err(e) = self
                        .network_command_tx
                        .send(NetworkActorCommand::Unban(ip_addr))
                        .await
                    {
                        error!("Cannot send Unban message to NetworkActor: {e}.");
                        return Ok(false);
                    };

                    // Reset standing in database.
                    self.global_state_lock()
                        .peers()
                        .clear_stored_standing(ip_addr)
                        .await;
                } else {
                    warn!("Cannot ban peer: failed to extract IP address. Nothing to hammer.");
                }

                Ok(false)
            }
            RPCServerToMain::UnbanAll => {
                log_slow_scope!(fn_name!() + "::RPCServerToMain::UnbanAll");

                // Reset standings.
                self.global_state_lock()
                    .peers()
                    .clear_all_stored_standings()
                    .await;

                // Instruct NetworkActor to revoke bans.
                if let Err(e) = self
                    .network_command_tx
                    .send(NetworkActorCommand::UnbanAll)
                    .await
                {
                    error!("Cannot send UnbanAll message to NetworkActor: {e}.");
                }

                Ok(false)
            }
            RPCServerToMain::Dial(address) => {
                log_slow_scope!(fn_name!() + "::RPCServerToMain::Dial");

                // Pass on message to NetworkActor.
                if let Err(e) = self
                    .network_command_tx
                    .send(NetworkActorCommand::Dial(address))
                    .await
                {
                    error!("Cannot send Dial message to NetworkActor: {e}.");
                }

                Ok(false)
            }
            RPCServerToMain::ProbeNat => {
                log_slow_scope!(fn_name!() + "::RPCServerToMain::ProbeNat");

                // Pass on message to NetworkActor.
                if let Err(e) = self
                    .network_command_tx
                    .send(NetworkActorCommand::ProbeNat)
                    .await
                {
                    error!("Cannot send ProbeNat message to NetworkActor: {e}.");
                }

                Ok(false)
            }
            RPCServerToMain::ResetRelayReservations => {
                log_slow_scope!(fn_name!() + "::RPCServerToMain::ResetRelayReservations");

                // Pass on message to NetworkActor.
                if let Err(e) = self
                    .network_command_tx
                    .send(NetworkActorCommand::ResetRelayReservations)
                    .await
                {
                    error!("Cannot send ResetRelayReservations message to NetworkActor: {e}.");
                }

                Ok(false)
            }
            RPCServerToMain::GetNetworkOverview(channel) => {
                log_slow_scope!(fn_name!() + "::RPCServerToMain::ResetRelayReservations");

                // Pass on message to NetworkActor.
                if let Err(e) = self
                    .network_command_tx
                    .send(NetworkActorCommand::GetNetworkOverview(channel))
                    .await
                {
                    error!("Cannot send GetNetworkOverview message to NetworkActor: {e}.");
                }

                Ok(false)
            }
            RPCServerToMain::BumpKeyDerivationIndex(key_type, derivation_index) => {
                log_slow_scope!(fn_name!() + "::RPCServerToMain::BumpKeyDerivationIndex");

                let wallet_state = &mut self.global_state_lock.lock_guard_mut().await.wallet_state;
                let current_counter = wallet_state.key_counter(key_type);
                let max_index = current_counter + MAX_DERIVATION_INDEX_BUMP;
                if derivation_index < current_counter || derivation_index > max_index {
                    warn!("New derivation index {derivation_index} for key type {key_type} not in range [{current_counter}; {max_index}]. Operation declined.");
                    return Ok(false);
                }

                wallet_state
                    .bump_derivation_index(key_type, derivation_index)
                    .await;
                Ok(false)
            }
            RPCServerToMain::GenerateNewAddress {
                key_type,
                return_channel,
            } => {
                log_slow_scope!(fn_name!() + "::RPCServerToMain::GenerateNewAddress");

                let spending_key = self
                    .global_state_lock
                    .lock_guard_mut()
                    .await
                    .wallet_state
                    .next_unused_spending_key(key_type)
                    .await;
                let address = spending_key.to_address();

                match return_channel.send(address) {
                    Ok(_) => debug!("Generated new {key_type} address."),
                    Err(_) => error!("Cannot send new address back to caller."),
                };

                Ok(false)
            }
            RPCServerToMain::BumpFee {
                transaction_kernel_id,
                amount,
                timestamp,
            } => {
                log_slow_scope!(fn_name!() + "::RPCServerToMain::BumpFee");

                let job = self
                    .global_state_lock
                    .api_mut()
                    .tx_initiator_mut()
                    .bump_fee_job(transaction_kernel_id, amount, timestamp)
                    .await;
                match job {
                    Ok(job) => {
                        let vm_job_queue = vm_job_queue();
                        let global_state_lock = self.global_state_lock.clone();
                        let main_to_peer_broadcast_tx = self.main_to_peer_broadcast_tx.clone();
                        tokio::task::spawn(async move {
                            job.handle_upgrade(
                                vm_job_queue,
                                global_state_lock,
                                main_to_peer_broadcast_tx,
                            )
                            .await
                        });
                    }
                    Err(err) => {
                        error!("Cannot bump fee of transaction {transaction_kernel_id}: {err}");
                    }
                }

                Ok(false)
            }
        }
    }

    /// Handle a message from the sync loop.
    async fn handle_sync_loop_message(
        &mut self,
        sync_loop_message: SyncToMain,
        sync_loop_handle: SyncLoopHandle,
    ) -> Option<SyncLoopHandle> {
        match sync_loop_message {
            SyncToMain::Finished(block_height) => {
                info!("Finished syncing to block height {block_height}.");

                // Delete external sync anchor.
                self.global_state_lock
                    .lock_guard_mut()
                    .await
                    .net
                    .sync_anchor = None;

                // Pass on "finished" message to miner.
                self.main_to_miner_tx.send(MainToMiner::StopSyncing);
                self.main_to_miner_tx.send(MainToMiner::NewBlock);

                // Show finished where RPC server will look.
                self.global_state_lock
                    .lock_guard_mut()
                    .await
                    .net
                    .sync_status = SyncStatus::Synced;

                // The sync loop cleaned up after itself. No need to abort tasks
                // or delete files. Just drop the handle.
                return None;
            }
            SyncToMain::Error => {
                error!("Failed to sync.");

                // Delete external sync anchor.
                self.global_state_lock
                    .lock_guard_mut()
                    .await
                    .net
                    .sync_anchor = None;

                // Tell miner that syncing stopped. However, since syncing
                // failed there is no new block.
                self.main_to_miner_tx.send(MainToMiner::StopSyncing);

                // Provoke block height notification messages from peers. This
                // could start a new sync loop, and that one might finish
                // successfully.
                self.main_to_peer_broadcast(MainToPeerTask::RequestBlockNotification);

                // Show unknown current state where RPC server will look.
                self.global_state_lock
                    .lock_guard_mut()
                    .await
                    .net
                    .sync_status = SyncStatus::Unknown;

                // If we go the error message, the sync loop halted in error but
                // somewhat gracefully. Specifically, the sync loop would have
                // cleaned up after itself. So no need to abort tasks or delete
                // files. Just drop the handle.
                return None;
            }
            SyncToMain::TipSuccessor { block, auth_path } => {
                log_slow_scope!(fn_name!() + "::PeerTaskToMain::TipSuccessor");
                let height = block.header().height;

                let mut global_state_mut = self.global_state_lock.lock_guard_mut().await;
                let new_canonical = global_state_mut.incoming_block_is_more_canonical(&block);

                // Store block, whether as tip or not.
                if !new_canonical {
                    if let Err(e) = global_state_mut.store_block_not_tip(*block).await {
                        panic!("Could not store sync block {}: {e}.", height);
                    }
                } else {
                    if let Err(e) = global_state_mut.set_new_tip(*block).await {
                        panic!("Could not store sync block {} as new tip: {e}.", height);
                    }

                    // The block is now the tip, and the sync loop deletes its
                    // copy of the block's authentication path. Retain the path
                    // for the tip as it's needed to serve other syncing peers
                    // with authentication paths.
                    if let Some(sync_anchor) = &mut global_state_mut.net.sync_anchor {
                        sync_anchor.tip_auth_path = auth_path.map(|auth_path| (height, auth_path));
                    }
                }

                // Flush.
                if let Err(e) = global_state_mut.flush_databases().await {
                    panic!("Could not flush databases following block write: {e}.");
                }

                // Report.
                info!("Processed block {height} from sync loop.");
            }
            SyncToMain::RequestBlocks(block_requests) => {
                // Distribute requests.
                for BlockRequest {
                    peer_handle,
                    height,
                } in block_requests
                {
                    self.main_to_peer_broadcast(MainToPeerTask::RequestBlockByHeight {
                        target_peer: peer_handle,
                        height,
                    });
                }
            }
            SyncToMain::Status(status) => {
                info!("Sync loop progress: {status}.");
                // Store on network state.
                self.global_state_lock
                    .lock_guard_mut()
                    .await
                    .net
                    .sync_status = SyncStatus::Syncing(status);
            }
            SyncToMain::Punish(peers) => {
                for peer in peers {
                    self.main_to_peer_broadcast(MainToPeerTask::PeerSynchronizationTimeout(peer));
                }
            }
            SyncToMain::Coverage {
                coverage,
                peer_handle,
            } => {
                self.main_to_peer_broadcast(MainToPeerTask::SyncCoverage {
                    coverage,
                    peer_handle,
                });
            }
            SyncToMain::UnableToServeValidatedBlock { peer_handle } => {
                self.main_to_peer_broadcast(MainToPeerTask::UnableToServeValidatedBlock {
                    peer_handle,
                });
            }
            SyncToMain::SyncBlock {
                block,
                peer_handle,
                auth_path,
            } => {
                self.main_to_peer_broadcast(MainToPeerTask::SyncBlock {
                    block,
                    peer_handle,
                    auth_path,
                });
            }
        }

        Some(sync_loop_handle)
    }

    async fn graceful_shutdown(
        &mut self,
        join_handles: Vec<JoinHandle<()>>,
        maybe_sync_loop_handle: Option<SyncLoopHandle>,
    ) -> Result<()> {
        info!("Shutdown initiated.");

        // If the sync loop is active, stop it.
        if let Some(sync_loop_handle) = maybe_sync_loop_handle {
            sync_loop_handle.abort().await;
        }

        // Stop mining
        self.main_to_miner_tx.send(MainToMiner::Shutdown);

        // Send 'bye' message to all peers.
        let pmsg = MainToPeerTask::DisconnectAll();
        self.main_to_peer_broadcast(pmsg);
        debug!("sent bye");

        // Tell network actor to shut down swarm.
        if let Err(e) = self
            .network_command_tx
            .send(NetworkActorCommand::Shutdown)
            .await
        {
            error!("Could not send Shutdown command to Network Actor: {e}.");
        };

        // Flush all databases
        self.global_state_lock.flush_databases().await?;

        // Keep what allows reorganizations to be followed after a restart.
        let stored = {
            let state = self.global_state_lock.lock_guard().await;
            state.store_recent_mutator_sets().await
        };
        if let Err(e) = stored {
            warn!("Could not store recent mutator sets: {e}");
        }

        tokio::time::sleep(Duration::from_millis(50)).await;

        // Child tasks should have finished by now. If not, abort them.
        for jh in &join_handles {
            jh.abort();
        }

        // wait for all to finish.
        futures::future::join_all(join_handles).await;

        Ok(())
    }

    // broadcasts message to peers (if any connected)
    //
    // panics if broadcast failed and channel receiver_count is non-zero
    // indicating we have peer connections.
    fn main_to_peer_broadcast(&self, msg: MainToPeerTask) {
        if let Err(e) = self.main_to_peer_broadcast_tx.send(msg) {
            // tbd: maybe we should just log an error and ignore rather
            // than panic.  but for now this preserves prior behavior
            let receiver_count = self.main_to_peer_broadcast_tx.receiver_count();
            assert_eq!(
                receiver_count, 0,
                "failed to broadcast message from main to {} peer loops: {:?}",
                receiver_count, e
            );
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::net::SocketAddr;
    use std::str::FromStr;
    use std::time::UNIX_EPOCH;

    use macro_rules_attr::apply;
    use neptune_consensus::block::test_helpers::invalid_empty_block;
    use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;
    use neptune_p2p::peer::peer_info::pseudorandom_peer_id;
    use neptune_primitives::network::Network;
    use neptune_wallet::address::generation_address::GenerationReceivingAddress;
    use neptune_wallet::address::KeyType;
    use neptune_wallet::address::ReceivingAddress;
    use neptune_wallet::utxo_notification::UtxoNotificationMedium;
    use tracing_test::traced_test;

    use super::*;
    use crate::application::config::cli_args;
    use crate::application::config::node_type::NodeType;
    use crate::tests::shared::blocks::block_with_outputs;
    use crate::tests::shared::blocks::invalid_empty_block1_with_guesser_fraction;
    use crate::tests::shared::globalstate::get_dummy_peer_incoming;
    use crate::tests::shared::globalstate::get_test_genesis_setup;
    use crate::tests::shared_tokio_runtime;
    use crate::MINER_CHANNEL_CAPACITY;

    impl MainLoopHandler {
        fn mutable(&mut self) -> MutableMainLoopState {
            MutableMainLoopState::new(std::mem::take(&mut self.task_handles))
        }
    }

    struct TestSetup {
        main_loop_handler: MainLoopHandler,
        main_to_peer_rx: broadcast::Receiver<MainToPeerTask>,
        main_to_miner_rx: mpsc::Receiver<MainToMiner>,
    }

    /// Return a state synced to the genesis block, with the devnet wallet.
    async fn setup(
        num_init_peers_outgoing: u8,
        num_peers_incoming: u8,
        cli: cli_args::Args,
    ) -> TestSetup {
        const CHANNEL_CAPACITY_MINER_TO_MAIN: usize = 10;

        let (
            main_to_peer_tx,
            main_to_peer_rx,
            peer_to_main_tx,
            peer_to_main_rx,
            network_command_tx,
            network_event_rx,
            state,
            _own_handshake_data,
        ) = get_test_genesis_setup(num_init_peers_outgoing, cli)
            .await
            .unwrap();
        assert!(
            state.peers().with_connected(|connected| connected
                .values()
                .all(|peer| peer.connection_is_outbound())),
            "Test assumption: All initial peers must represent outgoing connections."
        );

        for i in 0..num_peers_incoming {
            let peer_address = SocketAddr::from_str(&format!("255.254.253.{i}:8080")).unwrap();
            let peer_id = pseudorandom_peer_id(&peer_address);
            state
                .peers()
                .insert(peer_id, get_dummy_peer_incoming(peer_address));
        }

        let incoming_peer_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();

        let (main_to_miner_tx, main_to_miner_rx) =
            mpsc::channel::<MainToMiner>(MINER_CHANNEL_CAPACITY);
        let (_miner_to_main_tx, miner_to_main_rx) =
            mpsc::channel::<MinerToMain>(CHANNEL_CAPACITY_MINER_TO_MAIN);
        let (_rpc_server_to_main_tx, rpc_server_to_main_rx) =
            mpsc::channel::<RPCServerToMain>(CHANNEL_CAPACITY_MINER_TO_MAIN);

        let task_join_handles = vec![];

        let main_loop_handler = MainLoopHandler::new(
            incoming_peer_listener,
            state,
            main_to_peer_tx,
            peer_to_main_tx,
            main_to_miner_tx,
            network_command_tx,
            peer_to_main_rx,
            miner_to_main_rx,
            rpc_server_to_main_rx,
            network_event_rx,
            task_join_handles,
        );
        TestSetup {
            main_loop_handler,
            main_to_peer_rx,
            main_to_miner_rx,
        }
    }

    #[traced_test]
    #[apply(shared_tokio_runtime)]
    async fn rescan_incoming_finds_expenditures() {
        // Ensure that rescans for incoming UTXO also checks newly registered
        // UTXOs for spent status. Otherwise wallet balances will be wrong.
        let utxo_index_options = [false, true];
        let notification_mediums = [
            UtxoNotificationMedium::OffChain,
            UtxoNotificationMedium::OnChain,
        ];

        for (notification_medium, with_utxo_index) in notification_mediums
            .into_iter()
            .cartesian_product(utxo_index_options.into_iter())
        {
            prop(with_utxo_index, notification_medium).await;
        }

        async fn prop(utxo_index: bool, notification_medium: UtxoNotificationMedium) {
            let network = Network::Main;
            let cli_args = cli_args::Args {
                network,
                utxo_index,
                ..Default::default()
            };
            let TestSetup {
                main_loop_handler: mut alice_main_loop,
                ..
            } = setup(1, 0, cli_args).await;
            let mut alice = alice_main_loop.global_state_lock.clone();

            let own_key = alice
                .lock_guard_mut()
                .await
                .wallet_state
                .wallet_entropy
                .nth_spending_key(KeyType::Generation, 1);
            let third_party_address: ReceivingAddress =
                GenerationReceivingAddress::derive_from_seed(Digest::default()).into();
            let outputs = vec![
                (
                    third_party_address,
                    NativeCurrencyAmount::coins(7),
                    UtxoNotificationMedium::OffChain,
                ),
                (
                    own_key.to_address(),
                    NativeCurrencyAmount::coins(2),
                    notification_medium,
                ),
            ];

            alice
                .lock_guard_mut()
                .await
                .wallet_state
                .bump_derivation_index(KeyType::Generation, 10)
                .await;

            let block = block_with_outputs(&mut alice, outputs).await;
            alice.set_new_tip(block.clone()).await.unwrap();

            let balance_timestamp = alice.lock_guard().await.chain.tip().header().timestamp;
            let expected_balance = NativeCurrencyAmount::coins(13);
            let balance = alice
                .lock_guard()
                .await
                .get_wallet_status_for_tip()
                .await
                .confirmed_available_balance(block.header().height, balance_timestamp);
            assert_eq!(
                expected_balance, balance,
                "Balance must be 13 after getting 20 and sending 7.\nExpected: {expected_balance}.\n Got: {balance}."
            );

            alice
                .lock_guard_mut()
                .await
                .wallet_state
                .wallet_db
                .clear_mutxos()
                .await;

            let mut mutable_main_loop_state = alice_main_loop.mutable();
            let all_keys = alice
                .lock_guard()
                .await
                .wallet_state
                .get_all_known_spending_keys()
                .collect_vec();

            // Do *not* hold any lock on Alice's global state here, as the
            // calls obviously require a write-lock on the state.
            alice_main_loop
                .handle_rpc_server_message(
                    RPCServerToMain::RescanAnnounced {
                        first: 0.into(),
                        last: 10.into(),
                        keys: all_keys,
                    },
                    &mut mutable_main_loop_state,
                )
                .await
                .unwrap();
            alice_main_loop
                .handle_rpc_server_message(
                    RPCServerToMain::RescanExpected {
                        first: 0.into(),
                        last: 10.into(),
                    },
                    &mut mutable_main_loop_state,
                )
                .await
                .unwrap();

            // Sleep to allow calls to complete, as they happen in spawned
            // tasks.
            tokio::time::sleep(std::time::Duration::from_millis(1000)).await;

            let balance_again = alice
                .lock_guard()
                .await
                .get_wallet_status_for_tip()
                .await
                .confirmed_available_balance(block.header().height, balance_timestamp);
            assert_eq!(
                expected_balance, balance_again,
                "Balance after rescan must agree with original balance, \
                     since rescan must also account for expenditures."
            );
        }
    }

    #[apply(shared_tokio_runtime)]
    async fn handle_self_guessed_block_new_tip() {
        // A new tip is registered by main_loop. Verify correct state update.
        let TestSetup {
            mut main_loop_handler,
            mut main_to_peer_rx,
            ..
        } = setup(1, 0, cli_args::Args::default()).await;
        let network = main_loop_handler.global_state_lock.cli().network;
        let mut mutable_main_loop_state = main_loop_handler.mutable();

        let block1 = invalid_empty_block(&Block::genesis(network), network);

        assert!(
            main_loop_handler
                .global_state_lock
                .lock_guard()
                .await
                .chain
                .tip()
                .header()
                .height
                .is_genesis(),
            "Tip must be genesis prior to handling of new block"
        );

        let block1 = Box::new(block1);
        main_loop_handler
            .handle_self_guessed_block(&mut mutable_main_loop_state, block1.clone())
            .await
            .unwrap();
        let new_block_height: u64 = main_loop_handler
            .global_state_lock
            .lock_guard()
            .await
            .chain
            .tip()
            .header()
            .height
            .into();
        assert_eq!(
            1u64, new_block_height,
            "Tip height must be 1 after handling of new block"
        );
        let msg_to_peer_loops = main_to_peer_rx.recv().await.unwrap();
        if let MainToPeerTask::Block(block_to_peers) = msg_to_peer_loops {
            assert_eq!(
                block1, block_to_peers,
                "Peer loops must have received block 1"
            );
        } else {
            panic!("Must have sent block notification to peer loops")
        }
    }

    mod update_mempool_txs {
        use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;

        use super::*;
        use crate::tests::shared::blocks::fake_valid_deterministic_successor;
        use crate::tests::shared::mock_tx::genesis_tx_with_proof_type;

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn tx_ms_updating() {
            // Create a transaction, and insert it into the mempool. Receive a
            // block that does not include the transaction. Verify that the
            // transaction is updated to be valid under the new mutator set
            // after the application of the block and the invocation of the
            // relevant functions.
            let network = Network::Testnet(42);
            let fee = NativeCurrencyAmount::coins(1);
            let proof_job_options = TritonVmProofJobOptions::default_with_network(network);

            let genesis_block = Block::genesis(network);
            let block1 = fake_valid_deterministic_successor(&genesis_block, network).await;
            let cli = cli_args::Args {
                tx_proving_capability: Some(TxProvingCapability::SingleProof),
                network,
                ..Default::default()
            };
            for tx_proving_capability in [
                TxProvingCapability::ProofCollection,
                TxProvingCapability::SingleProof,
            ] {
                let num_outgoing_connections = 0;
                let num_incoming_connections = 0;
                let TestSetup {
                    mut main_loop_handler,
                    mut main_to_peer_rx,
                    ..
                } = setup(
                    num_outgoing_connections,
                    num_incoming_connections,
                    cli.clone(),
                )
                .await;

                // First insert a PW backed transaction to ensure PW is
                // present, as this determines what MS-data updating jobs are
                // returned.
                let pw_tx =
                    genesis_tx_with_proof_type(TxProvingCapability::PrimitiveWitness, network, fee)
                        .await;
                let tx = genesis_tx_with_proof_type(tx_proving_capability, network, fee).await;
                let update_jobs = {
                    let mut gsl = main_loop_handler.global_state_lock.lock_guard_mut().await;
                    gsl.mock_mempool_time(tx.kernel.timestamp);
                    gsl.mempool_insert(pw_tx.into(), UpgradePriority::Critical)
                        .await;
                    gsl.mempool_insert(tx.clone().into(), UpgradePriority::Critical)
                        .await;
                    gsl.set_new_tip(block1.clone()).await.unwrap()
                };

                assert_eq!(1, update_jobs.len(), "Must return 1 job for MS-updating");

                let original_outputs = tx.kernel.outputs.clone();
                let (update_sender, mut update_receiver) =
                    mpsc::channel::<Vec<MempoolUpdateJobResult>>(TX_UPDATER_CHANNEL_CAPACITY);
                MainLoopHandler::update_mempool_jobs(
                    main_loop_handler.global_state_lock.clone(),
                    update_jobs,
                    vm_job_queue(),
                    update_sender,
                    proof_job_options.clone(),
                )
                .await;

                let msg = update_receiver.recv().await.unwrap();
                assert_eq!(1, msg.len(), "Must return exactly one update result");
                assert!(
                    matches!(msg[0], MempoolUpdateJobResult::Success { .. }),
                    "Update must be a success"
                );

                main_loop_handler.handle_updated_mempool_txs(msg).await;

                // Verify that
                // a) mempool contains the updated transaction, and
                // b) that peers were informed of the new transaction, if the
                //    transaction is shareable, i.e. is not only backed by a
                //    primitive witness.
                // c) tx-outputs are unchanged by tx-update
                let txid = tx.txid();
                let block1_msa = block1.mutator_set_accumulator_after().unwrap();
                let new_tx = main_loop_handler
                    .global_state_lock
                    .lock_guard()
                    .await
                    .mempool()
                    .get(txid)
                    .unwrap()
                    .clone();
                assert!(
                    new_tx.is_confirmable_relative_to(&block1_msa),
                    "transaction must be updatable"
                );

                let peer_msg = main_to_peer_rx.recv().await.unwrap();
                let MainToPeerTask::TransactionNotification(tx_notification) = peer_msg else {
                    panic!("Outgoing peer message must be tx notification");
                };
                assert_eq!(txid, tx_notification.txid);
                assert_eq!(block1_msa.hash(), tx_notification.mutator_set_hash);

                let new_outputs = new_tx.kernel.outputs.clone();
                assert_eq!(
                    original_outputs, new_outputs,
                    "Ouputs must be unchanged as a result of an update. \
                    Otherwise output tracking is compromised."
                );
            }
        }
    }

    mod proof_upgrader {
        use neptune_consensus::consensus_rule_set::ConsensusRuleSet;
        use neptune_consensus::transaction::Transaction;
        use neptune_consensus::transaction::TransactionProof;
        use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;
        use neptune_mempool::transaction_proof_quality::TransactionProofQuality;
        use neptune_primitives::block_height::BlockHeight;
        use neptune_primitives::timestamp::Timestamp;
        use neptune_wallet::transaction_output::TxOutput;

        use super::*;
        use crate::state::transaction::tx_creation_config::TxCreationConfig;

        async fn tx_no_outputs(
            global_state_lock: &mut GlobalStateLock,
            tx_proof_type: TxProvingCapability,
            fee: NativeCurrencyAmount,
            consensus_rule_set: ConsensusRuleSet,
        ) -> Arc<Transaction> {
            let change_key = global_state_lock
                .lock_guard()
                .await
                .wallet_state
                .wallet_entropy
                .nth_generation_spending_key_for_tests(0);
            let in_seven_months = global_state_lock
                .lock_guard()
                .await
                .chain
                .tip()
                .header()
                .timestamp
                + Timestamp::months(7);

            let config = TxCreationConfig::default()
                .recover_change_off_chain(change_key.into())
                .with_prover_capability(tx_proof_type);
            global_state_lock
                .api()
                .tx_initiator_internal()
                .create_transaction(
                    Vec::<TxOutput>::new().into(),
                    fee,
                    in_seven_months,
                    config,
                    consensus_rule_set,
                )
                .await
                .unwrap()
                .transaction
        }

        #[apply(shared_tokio_runtime)]
        #[traced_test]
        async fn upgrade_proof_collection_to_single_proof_foreign_tx() {
            let num_outgoing_connections = 0;
            let num_incoming_connections = 0;

            // Force instance to create SingleProofs, otherwise CI and other
            // weak machines fail.
            let network = Network::Testnet(42);
            let cli = cli_args::Args {
                tx_proving_capability: Some(TxProvingCapability::SingleProof),
                tx_proof_upgrading: true,
                network,
                ..Default::default()
            };

            let TestSetup {
                mut main_loop_handler,
                mut main_to_peer_rx,
                ..
            } = setup(num_outgoing_connections, num_incoming_connections, cli).await;

            let mut mutable_main_loop_state = main_loop_handler.mutable();

            assert!(
                main_loop_handler
                    .proof_upgrader(&mut mutable_main_loop_state)
                    .await
                    .is_ok(),
                "Scheduled task returns OK when run on empty mempool"
            );

            let consensus_rule_set = ConsensusRuleSet::infer_from(network, BlockHeight::genesis());
            let fee = NativeCurrencyAmount::coins(1);
            let proof_collection_tx = tx_no_outputs(
                &mut main_loop_handler.global_state_lock,
                TxProvingCapability::ProofCollection,
                fee,
                consensus_rule_set,
            )
            .await;

            main_loop_handler
                .global_state_lock
                .lock_guard_mut()
                .await
                .mempool_insert((*proof_collection_tx).clone(), UpgradePriority::Irrelevant)
                .await;
            assert!(
                main_loop_handler
                    .proof_upgrader(&mut mutable_main_loop_state)
                    .await
                    .is_ok(),
                "Scheduled task must return OK when it's time to upgrade"
            );

            // Wait for upgrade task to finish.
            let handle = mutable_main_loop_state.proof_upgrader_task.unwrap().await;
            assert!(
                handle.is_ok(),
                "Proof-upgrade task must finish successfully."
            );

            // At this point there should be one transaction in the mempool,
            // which is (if all is well) the merger of the ProofCollection
            // transaction inserted above and one of the upgrader's fee
            // gobblers. The point is that this transaction is a SingleProof
            // transaction, so test that.
            let (merged_txid, _) = main_loop_handler
                .global_state_lock
                .lock_guard()
                .await
                .mempool()
                .fee_density_iter()
                .next_back()
                .expect("mempool should contain one item here");

            let state = main_loop_handler.global_state_lock.lock_guard().await;
            let (mempool_tx, priority) = state.mempool().get_with_priority(merged_txid).unwrap();
            assert!(
                matches!(mempool_tx.proof, TransactionProof::SingleProof(_)),
                "Proof in mempool must now be of type single proof"
            );

            println!("priority: {priority:?}");

            let timestamp = Timestamp::now();
            let unconfirmed = state
                .get_wallet_status_for_tip()
                .await
                .unconfirmed_available_balance(timestamp);

            assert!(
                matches!(priority, UpgradePriority::Interested(_)),
                "Upgraded tx must have priority 'interested'"
            );
            assert_eq!(priority, UpgradePriority::Interested(unconfirmed));

            match main_to_peer_rx.recv().await {
                Ok(MainToPeerTask::TransactionNotification(tx_noti)) => {
                    assert_eq!(merged_txid, tx_noti.txid);
                    assert_eq!(TransactionProofQuality::SingleProof, tx_noti.proof_quality);
                },
                other => panic!("Must have sent transaction notification to peer loop after successful proof upgrade. Got:\n{other:?}"),
            }
        }
    }

    #[test]
    fn older_systemtime_ranks_first() {
        let start = UNIX_EPOCH;
        let other = UNIX_EPOCH + Duration::from_secs(1000);
        let mut instants = [start, other];

        assert_eq!(
            start,
            instants.iter().copied().min_by(|l, r| l.cmp(r)).unwrap()
        );

        instants.reverse();

        assert_eq!(
            start,
            instants.iter().copied().min_by(|l, r| l.cmp(r)).unwrap()
        );
    }

    #[traced_test]
    #[apply(shared_tokio_runtime)]
    async fn should_switch_guessing_proposal_iff_better() {
        let network = Network::Main;
        let cli = cli_args::Args {
            network,
            guess: true,
            ..Default::default()
        };

        let TestSetup {
            mut main_loop_handler,
            mut main_to_miner_rx,
            ..
        } = setup(1, 0, cli).await;
        let mut mutable_main_loop_state = main_loop_handler.mutable();

        let proposal_0_5 = invalid_empty_block1_with_guesser_fraction(network, 0.5).await;
        let proposal_0_55 = invalid_empty_block1_with_guesser_fraction(network, 0.55).await;

        // New proposal when none is known: must inform mine loop
        main_loop_handler
            .handle_peer_task_message(
                PeerTaskToMain::BlockProposal(Box::new(proposal_0_5.clone())),
                &mut mutable_main_loop_state,
            )
            .await
            .unwrap();
        let MainToMiner::NewBlockProposal = main_to_miner_rx
            .try_recv()
            .expect("Block proposal warrants miner message")
        else {
            panic!("Expected new block proposal message");
        };
        let BlockProposal::ForeignComposition(best_known_proposal0) = main_loop_handler
            .global_state_lock
            .lock_guard()
            .await
            .mining_state
            .block_proposal
            .clone()
        else {
            panic!("Block proposal must be known and foreign")
        };
        assert_eq!(
            proposal_0_5.pow_mast_paths(),
            best_known_proposal0.pow_mast_paths(),
            "Best known proposal must be set to expected value"
        );

        // Mock that the mine loop updates its guessing status to work on this
        // proposal, since mine-loop is not running in this test.
        main_loop_handler
            .global_state_lock
            .set_mining_status_to_guessing(&proposal_0_5, None)
            .await;

        // Any improvement, must inform mine loop.
        main_loop_handler
            .handle_peer_task_message(
                PeerTaskToMain::BlockProposal(Box::new(proposal_0_55.clone())),
                &mut mutable_main_loop_state,
            )
            .await
            .unwrap();
        let MainToMiner::NewBlockProposal = main_to_miner_rx
            .try_recv()
            .expect("Block proposal warrants miner message")
        else {
            panic!("Expected new block proposal message bc proposal is better");
        };
        let BlockProposal::ForeignComposition(best_known_proposal1) = main_loop_handler
            .global_state_lock
            .lock_guard()
            .await
            .mining_state
            .block_proposal
            .clone()
        else {
            panic!("Block proposal must be known and foreign")
        };
        assert_eq!(
            proposal_0_55.pow_mast_paths(),
            best_known_proposal1.pow_mast_paths(),
            "Best known proposal must be set to best-known value"
        );

        // Worse proposal, don't inform mine loop.
        main_loop_handler
            .handle_peer_task_message(
                PeerTaskToMain::BlockProposal(Box::new(proposal_0_5.clone())),
                &mut mutable_main_loop_state,
            )
            .await
            .unwrap();
        assert!(
            main_to_miner_rx.try_recv().is_err(),
            "No message may be sent for a worse proposal"
        );
        let BlockProposal::ForeignComposition(best_known_proposal2) = main_loop_handler
            .global_state_lock
            .lock_guard()
            .await
            .mining_state
            .block_proposal
            .clone()
        else {
            panic!("Block proposal must be known and foreign")
        };
        assert_eq!(
            proposal_0_55.pow_mast_paths(),
            best_known_proposal2.pow_mast_paths(),
            "Best known proposal must be kept"
        );

        drop(main_loop_handler);
        drop(main_to_miner_rx);
    }

    mod peer_messages {
        use neptune_primitives::block_height::BlockHeight;

        use super::*;

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn main_loop_does_not_do_verification() {
            // Ensure that the main loop does no validation of block validity
            // or PoW, as these checks belong in the peer loop, or elsewhere.
            let network = Network::Main;
            let cli = cli_args::Args::default_with_network(network);
            let TestSetup {
                mut main_loop_handler,
                ..
            } = setup(1, 1, cli).await;
            let mut main_loop_state = main_loop_handler.mutable();

            let genesis = Block::genesis(network);
            let block1 = invalid_empty_block(&genesis, network);
            assert!(
                !block1
                    .is_valid(&genesis, block1.header().timestamp, network)
                    .await
            );
            assert!(!block1.has_proof_of_work(network, genesis.header()));

            let block2 = invalid_empty_block(&block1, network);
            assert!(
                !block2
                    .is_valid(&genesis, block2.header().timestamp, network)
                    .await
            );
            assert!(!block2.has_proof_of_work(network, block1.header()));

            assert_eq!(
                BlockHeight::genesis(),
                main_loop_handler
                    .global_state_lock
                    .lock_guard()
                    .await
                    .chain
                    .tip()
                    .header()
                    .height
            );
            main_loop_handler
                .handle_peer_task_message(
                    PeerTaskToMain::NewBlocks(vec![block1.clone()]),
                    &mut main_loop_state,
                )
                .await
                .unwrap();
            assert_eq!(
                block1.header().height,
                main_loop_handler
                    .global_state_lock
                    .lock_guard()
                    .await
                    .chain
                    .tip()
                    .header()
                    .height
            );

            main_loop_handler
                .handle_peer_task_message(
                    PeerTaskToMain::NewBlocks(vec![block1.clone(), block2.clone()]),
                    &mut main_loop_state,
                )
                .await
                .unwrap();
            assert_eq!(
                block2.header().height,
                main_loop_handler
                    .global_state_lock
                    .lock_guard()
                    .await
                    .chain
                    .tip()
                    .header()
                    .height
            );
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn new_block_from_peer_invokes_block_notify() {
            use std::fs;

            use neptune_consensus::proof_abstractions::test_helpers::test_helper_data_dir;

            use crate::tests::shared::files::unit_test_data_directory;
            use crate::tests::shared::files::wait_for_file_to_exist;

            #[cfg(not(windows))]
            const BLOCK_NOTIFY_SHELL_SCRIPT_NAME: &str = "block_notify_dummy.py";
            #[cfg(windows)]
            const BLOCK_NOTIFY_SHELL_SCRIPT_NAME: &str = "block_notify_dummy.bat";

            let network = Network::Main;
            let dummy_block = invalid_empty_block(&Block::genesis(network), network);
            let block_hash = dummy_block.hash();
            let tmp_dir = unit_test_data_directory(network).unwrap().root_dir_path();
            let mut expected_file_location = tmp_dir.clone();
            expected_file_location.push(block_hash.to_hex());
            expected_file_location.set_extension("block");

            // On receival of a new block: Call a script creating an empty file
            // using the block hash as the file name. The test data directory
            // must contain this shell script for this test to work.
            let test_data_directory = test_helper_data_dir();
            let cli = cli_args::Args {
                block_notify: Some(format!(
                    "{}{BLOCK_NOTIFY_SHELL_SCRIPT_NAME} %s {}",
                    test_data_directory.to_string_lossy(),
                    tmp_dir.to_string_lossy()
                )),
                network,
                ..Default::default()
            };

            let incoming_connections = 0;
            let outgoing_connections = 0;
            let TestSetup {
                mut main_loop_handler,
                ..
            } = setup(incoming_connections, outgoing_connections, cli).await;
            let mut mutable_main_loop_state = main_loop_handler.mutable();

            let msg = PeerTaskToMain::NewBlocks(vec![dummy_block]);
            main_loop_handler
                .handle_peer_task_message(msg, &mut mutable_main_loop_state)
                .await
                .unwrap();

            wait_for_file_to_exist(&expected_file_location)
                .await
                .unwrap();
            let _ = fs::remove_file(&expected_file_location);
        }
    }

    #[apply(shared_tokio_runtime)]
    async fn mutator_set_is_requested_from_the_peer_that_offered_the_chosen_tip() {
        use neptune_primitives::difficulty_control::ProofOfWork;
        use num_traits::Zero;
        use tokio::sync::broadcast::error::TryRecvError;

        use crate::state::tip_search::TipCandidate;

        let network = Network::Main;
        let TestSetup {
            mut main_loop_handler,
            mut main_to_peer_rx,
            ..
        } = setup(0, 0, cli_args::Args::default_with_network(network)).await;
        let mut mutable_main_loop_state = main_loop_handler.mutable();
        let genesis = Block::genesis(network);
        let block = invalid_empty_block(&genesis, network);
        let mutator_set_after = block.mutator_set_accumulator_after().unwrap();
        let candidate_with_work = |num_blocks: usize| {
            let mut work_since_activation = ProofOfWork::zero();
            for _ in 0..num_blocks {
                work_since_activation = work_since_activation + genesis.header().difficulty;
            }
            let candidate = TipCandidate {
                parent_accumulator: mutator_set_after.clone(),
                work_since_activation,
                block: block.clone(),
            };
            Box::new(candidate)
        };
        let [light_peer, heavy_peer, late_peer] = [(); 3].map(|()| PeerId::random());

        // Without a search, a candidate is dropped.
        main_loop_handler
            .handle_peer_task_message(
                PeerTaskToMain::TipCandidate(heavy_peer, candidate_with_work(2)),
                &mut mutable_main_loop_state,
            )
            .await
            .unwrap();
        assert_eq!(
            Err(TryRecvError::Empty),
            main_to_peer_rx.try_recv().map(drop)
        );

        // One candidate is not enough for a search that requires two.
        main_loop_handler
            .global_state_lock
            .lock_guard_mut()
            .await
            .net
            .tip_search = Some(TipSearch::new(2));
        main_loop_handler
            .handle_peer_task_message(
                PeerTaskToMain::TipCandidate(light_peer, candidate_with_work(1)),
                &mut mutable_main_loop_state,
            )
            .await
            .unwrap();
        assert_eq!(
            Err(TryRecvError::Empty),
            main_to_peer_rx.try_recv().map(drop)
        );

        main_loop_handler
            .handle_peer_task_message(
                PeerTaskToMain::TipCandidate(heavy_peer, candidate_with_work(2)),
                &mut mutable_main_loop_state,
            )
            .await
            .unwrap();
        let MainToPeerTask::RequestArchivalMutatorSet {
            target_peer,
            block_hash,
            msa_after,
        } = main_to_peer_rx.try_recv().unwrap()
        else {
            panic!("Expected a request for the archival mutator set");
        };
        assert_eq!(heavy_peer, target_peer);
        assert_eq!(block.hash(), block_hash);
        assert_eq!(mutator_set_after, msa_after);

        // A candidate that arrives after the choice changes nothing.
        main_loop_handler
            .handle_peer_task_message(
                PeerTaskToMain::TipCandidate(late_peer, candidate_with_work(3)),
                &mut mutable_main_loop_state,
            )
            .await
            .unwrap();
        assert_eq!(
            Err(TryRecvError::Empty),
            main_to_peer_rx.try_recv().map(drop)
        );
    }

    #[apply(shared_tokio_runtime)]
    async fn light_node_ignores_blocks_that_do_not_connect_to_its_recent_tips() {
        let network = Network::Main;
        let cli = cli_args::Args {
            node_type: NodeType::Light,
            ..cli_args::Args::default_with_network(network)
        };
        let mut main_loop_handler = setup(0, 0, cli).await.main_loop_handler;
        let mut main_loop_state = main_loop_handler.mutable();
        let genesis = Block::genesis(network);
        let block1 = invalid_empty_block(&genesis, network);
        let block2 = invalid_empty_block(&block1, network);
        let block3 = invalid_empty_block(&block2, network);

        let unconnected = vec![block2.clone(), block3.clone()];
        let connected = vec![block1, block2, block3.clone()];
        for (blocks, expected_tip) in [(unconnected, &genesis), (connected, &block3)] {
            main_loop_handler
                .handle_peer_task_message(PeerTaskToMain::NewBlocks(blocks), &mut main_loop_state)
                .await
                .unwrap();
            let state = main_loop_handler.global_state_lock.lock_guard().await;
            assert_eq!(expected_tip.hash(), state.chain.tip_hash());
        }
    }

    #[apply(shared_tokio_runtime)]
    async fn shutdown_stores_the_recent_mutator_sets() {
        use neptune_mempool::recent_mutator_sets::RecentMutatorSets;

        let network = Network::Main;
        let cli = cli_args::Args::default_with_network(network);
        let mut main_loop_handler = setup(0, 0, cli).await.main_loop_handler;
        let genesis = Block::genesis(network);
        let block1 = invalid_empty_block(&genesis, network);
        main_loop_handler
            .global_state_lock
            .set_new_tip(block1.clone())
            .await
            .unwrap();

        main_loop_handler
            .graceful_shutdown(vec![], None)
            .await
            .unwrap();

        let path = {
            let state = main_loop_handler.global_state_lock.lock_guard().await;
            let data_dir = state.chain.archival_state().data_dir();
            data_dir.recent_mutator_sets_file_path()
        };
        let stored: RecentMutatorSets =
            bincode::deserialize(&std::fs::read(path).unwrap()).unwrap();
        assert!(stored.ends_with(block1.hash()));
        assert!(stored.contains_block(genesis.hash()));
    }

    #[traced_test]
    #[apply(shared_tokio_runtime)]
    async fn downloaded_mutator_set_makes_chosen_block_the_tip_and_restarts_miner() {
        use neptune_archive::archival_state::ArchivalState;
        use neptune_primitives::difficulty_control::ProofOfWork;
        use neptune_wallet::mock_block::block_with_num_puts;
        use num_traits::Zero;

        use crate::state::tip_search::TipCandidate;

        let network = Network::Main;
        let cli = cli_args::Args {
            guess: true,
            node_type: NodeType::Light,
            ..cli_args::Args::default_with_network(network)
        };
        let genesis = Block::genesis(network);
        let block1 = block_with_num_puts(network, &genesis, 2, 3);
        let block2 = block_with_num_puts(network, &block1, 2, 3);

        // Take the mutator set after block 2 from a node that applied it.
        let mut server = setup(0, 0, cli.clone()).await.main_loop_handler;
        for block in [&block1, &block2] {
            server
                .global_state_lock
                .set_new_tip(block.clone())
                .await
                .unwrap();
        }
        let (stream_path, _) = server
            .global_state_lock
            .lock_guard()
            .await
            .chain
            .archival_state()
            .snapshot_mutator_set(block2.hash())
            .await
            .unwrap()
            .unwrap();
        let stream = std::fs::read(stream_path).unwrap();

        let TestSetup {
            mut main_loop_handler,
            mut main_to_miner_rx,
            mut main_to_peer_rx,
            ..
        } = setup(0, 0, cli).await;
        let mut main_loop_state = main_loop_handler.mutable();
        {
            let state = main_loop_handler.global_state_lock.lock_guard().await;
            let archival_state = state.chain.archival_state();
            archival_state
                .receive_mutator_set_frame(block2.hash(), 0, &stream)
                .await
                .unwrap();
            let is_valid = ArchivalState::validate_received_mutator_set(
                archival_state.data_dir(),
                block2.hash(),
                block2.mutator_set_accumulator_after().unwrap(),
            )
            .await
            .unwrap();
            assert!(is_valid);
        }

        // Without a search, the mutator set is not installed.
        main_loop_handler
            .handle_peer_task_message(
                PeerTaskToMain::ArchivalMutatorSet(block2.hash()),
                &mut main_loop_state,
            )
            .await
            .unwrap();
        {
            let state = main_loop_handler.global_state_lock.lock_guard().await;
            let archival_mutator_set = &state.chain.archival_state().archival_mutator_set;
            assert_eq!(genesis.hash(), state.chain.tip_hash());
            assert_eq!(genesis.hash(), archival_mutator_set.get_sync_label());
        }
        assert!(main_to_miner_rx.try_recv().is_err());

        let candidate = TipCandidate {
            block: block2.clone(),
            parent_accumulator: block1.mutator_set_accumulator_after().unwrap(),
            work_since_activation: ProofOfWork::zero(),
        };
        let mut tip_search = TipSearch::new(1);
        assert!(tip_search.offer(PeerId::random(), candidate).is_some());
        main_loop_handler
            .global_state_lock
            .lock_guard_mut()
            .await
            .net
            .tip_search = Some(tip_search);
        main_loop_handler
            .handle_peer_task_message(
                PeerTaskToMain::ArchivalMutatorSet(block2.hash()),
                &mut main_loop_state,
            )
            .await
            .unwrap();

        let state = main_loop_handler.global_state_lock.lock_guard().await;
        let archival_mutator_set = &state.chain.archival_state().archival_mutator_set;
        assert_eq!(block2.hash(), state.chain.tip_hash());
        assert_eq!(block2.hash(), archival_mutator_set.get_sync_label());
        assert!(state.net.tip_search.is_none());
        assert!(matches!(
            main_to_miner_rx.try_recv(),
            Ok(MainToMiner::NewBlock)
        ));

        // Blocks may have been found during the download.
        assert!(matches!(
            main_to_peer_rx.try_recv(),
            Ok(MainToPeerTask::RequestBlockNotification)
        ));
    }

    /// A tip candidate of the given height, not connected to any known block.
    fn candidate_of_height(height: u64) -> Box<crate::state::tip_search::TipCandidate> {
        use neptune_consensus::block::test_helpers::block_mmra_with_num_leafs;
        use neptune_primitives::difficulty_control::ProofOfWork;
        use num_traits::Zero;

        let genesis = Block::genesis(Network::Main);
        let mut block = invalid_empty_block(&genesis, Network::Main);
        block.kernel_mut().header.height = height.into();
        block.kernel_mut().body.block_mmr_accumulator = block_mmra_with_num_leafs(height, vec![]);
        Box::new(crate::state::tip_search::TipCandidate {
            block,
            parent_accumulator: genesis.mutator_set_accumulator_after().unwrap(),
            work_since_activation: ProofOfWork::zero(),
        })
    }

    #[apply(shared_tokio_runtime)]
    async fn only_a_light_node_far_behind_starts_to_catch_up() {
        let network = Network::Main;
        let threshold = 100;
        for (node_type, height, is_started) in [
            (NodeType::Light, threshold + 1, true),
            (NodeType::Light, threshold, false),
            (NodeType::Archival, threshold + 1, false),
        ] {
            let cli = cli_args::Args {
                node_type,
                sync_mode_threshold: threshold as usize,
                ..cli_args::Args::default_with_network(network)
            };
            let TestSetup {
                mut main_loop_handler,
                mut main_to_peer_rx,
                ..
            } = setup(0, 0, cli).await;
            let mut main_loop_state = main_loop_handler.mutable();
            main_loop_handler
                .global_state_lock
                .lock_guard_mut()
                .await
                .net
                .sync_status = SyncStatus::Synced;
            let candidate = candidate_of_height(height);
            let mut expected_anchor = candidate.block.body().block_mmr_accumulator.clone();
            expected_anchor.append(candidate.block.hash());
            let peer = PeerId::random();
            main_loop_handler
                .handle_peer_task_message(
                    PeerTaskToMain::TipCandidate(peer, candidate),
                    &mut main_loop_state,
                )
                .await
                .unwrap();

            let sent = main_to_peer_rx.try_recv();
            assert_eq!(is_started, sent.is_ok());
            let state = main_loop_handler.global_state_lock.lock_guard().await;
            let is_synced = state.net.sync_status == SyncStatus::Synced;
            assert_ne!(is_started, is_synced);
            if let Ok(sent) = sent {
                let MainToPeerTask::RequestBlockBatch {
                    target_peer,
                    request,
                } = sent
                else {
                    panic!("Expected a request for blocks");
                };
                assert_eq!(peer, target_peer);
                assert_eq!(vec![Block::genesis(network).hash()], request.known_blocks);
                assert_eq!(height as usize, request.max_response_len);
                assert_eq!(expected_anchor, request.anchor);
            }
        }
    }

    #[apply(shared_tokio_runtime)]
    async fn node_catches_up_with_one_peer_until_it_stalls_or_is_lost() {
        let cli = cli_args::Args {
            node_type: NodeType::Light,
            ..cli_args::Args::default_with_network(Network::Main)
        };
        let [first_peer, second_peer] = [(); 2].map(|()| PeerId::random());
        let peer_after = async |stalls: bool, message: Option<PeerTaskToMain>| {
            let mut main_loop_handler = setup(0, 0, cli.clone()).await.main_loop_handler;
            let mut main_loop_state = main_loop_handler.mutable();
            let offer = |peer| PeerTaskToMain::TipCandidate(peer, candidate_of_height(200));
            main_loop_handler
                .handle_peer_task_message(offer(first_peer), &mut main_loop_state)
                .await
                .unwrap();
            if stalls {
                let mut state = main_loop_handler.global_state_lock.lock_guard_mut().await;
                state
                    .net
                    .light_state_catch_up
                    .as_mut()
                    .unwrap()
                    .requested_at = Timestamp::now() - Timestamp::hours(1);
            }
            if let Some(message) = message {
                main_loop_handler
                    .handle_peer_task_message(message, &mut main_loop_state)
                    .await
                    .unwrap();
            }
            main_loop_handler
                .handle_peer_task_message(offer(second_peer), &mut main_loop_state)
                .await
                .unwrap();
            let state = main_loop_handler.global_state_lock.lock_guard().await;
            state.net.light_state_catch_up.as_ref().unwrap().peer
        };

        let dropped = PeerTaskToMain::DroppedPeer;
        let cannot_connect = PeerTaskToMain::CannotConnectToTipOf;
        for (stalls, message, expected) in [
            (false, None, first_peer),
            (true, None, second_peer),
            (false, Some(dropped(first_peer)), second_peer),
            (false, Some(dropped(second_peer)), first_peer),
            (false, Some(cannot_connect(second_peer)), first_peer),
        ] {
            assert_eq!(expected, peer_after(stalls, message).await);
        }
    }

    #[apply(shared_tokio_runtime)]
    async fn tip_search_is_started_when_node_cannot_connect_to_the_tip_of_a_peer() {
        use neptune_consensus::block::test_helpers::block_mmra_with_num_leafs;

        let cli = cli_args::Args {
            node_type: NodeType::Light,
            ..cli_args::Args::default_with_network(Network::Main)
        };
        let [peer, other_peer] = [(); 2].map(|()| PeerId::random());
        let hour_ago = Timestamp::now() - Timestamp::hours(1);
        let unanswered = TipSearch::new(2);
        let mut settled = TipSearch::new(1);
        settled.offer(other_peer, *candidate_of_height(1));
        for (catching_up_with, requested_at, tip_search, is_started) in [
            (None, Timestamp::now(), None, true),
            (None, Timestamp::now(), Some(unanswered), true),
            (None, Timestamp::now(), Some(settled), false),
            (Some(peer), Timestamp::now(), None, true),
            (Some(other_peer), Timestamp::now(), None, false),
            (Some(other_peer), hour_ago, None, true),
        ] {
            let was_searching = tip_search.is_some();
            let TestSetup {
                mut main_loop_handler,
                mut main_to_peer_rx,
                ..
            } = setup(0, 0, cli.clone()).await;
            let mut main_loop_state = main_loop_handler.mutable();
            {
                let mut state = main_loop_handler.global_state_lock.lock_guard_mut().await;
                state.net.tip_search = tip_search;
                state.net.light_state_catch_up = catching_up_with.map(|peer| LightStateCatchUp {
                    peer,
                    anchor: block_mmra_with_num_leafs(3, vec![]),
                    requested_at,
                });
            }

            main_loop_handler
                .handle_peer_task_message(
                    PeerTaskToMain::CannotConnectToTipOf(peer),
                    &mut main_loop_state,
                )
                .await
                .unwrap();
            let sent = main_to_peer_rx.try_recv();
            assert_eq!(is_started, matches!(sent, Ok(MainToPeerTask::RequestTip)));
            assert_eq!(is_started, sent.is_ok());
            let state = main_loop_handler.global_state_lock.lock_guard().await;
            assert_eq!(is_started || was_searching, state.net.tip_search.is_some());
        }
    }

    #[apply(shared_tokio_runtime)]
    async fn tip_search_ends_without_a_download_if_no_block_has_more_work() {
        let network = Network::Main;
        let genesis = Block::genesis(network);
        let own_tip = invalid_empty_block(&genesis, network);
        let heavier = invalid_empty_block(&own_tip, network);
        let cli = cli_args::Args {
            node_type: NodeType::Light,
            ..cli_args::Args::default_with_network(network)
        };
        for (block, has_more_work) in [(&genesis, false), (&own_tip, false), (&heavier, true)] {
            let TestSetup {
                mut main_loop_handler,
                mut main_to_peer_rx,
                ..
            } = setup(0, 0, cli.clone()).await;
            let mut main_loop_state = main_loop_handler.mutable();
            {
                let mut state = main_loop_handler.global_state_lock.lock_guard_mut().await;
                state.set_new_tip(own_tip.clone()).await.unwrap();
                state.net.tip_search = Some(TipSearch::new(1));
            }

            let mut candidate = candidate_of_height(1);
            candidate.block = block.clone();
            main_loop_handler
                .handle_peer_task_message(
                    PeerTaskToMain::TipCandidate(PeerId::random(), candidate),
                    &mut main_loop_state,
                )
                .await
                .unwrap();
            assert_eq!(has_more_work, main_to_peer_rx.try_recv().is_ok());
            let state = main_loop_handler.global_state_lock.lock_guard().await;
            assert_eq!(has_more_work, state.net.tip_search.is_some());
        }
    }

    #[apply(shared_tokio_runtime)]
    async fn blocks_are_requested_until_the_tip_of_the_peer_is_reached() {
        use neptune_consensus::block::test_helpers::block_mmra_with_num_leafs;
        use neptune_wallet::mock_block::block_with_num_puts;

        let network = Network::Main;
        let cli = cli_args::Args {
            node_type: NodeType::Light,
            ..cli_args::Args::default_with_network(network)
        };
        let TestSetup {
            mut main_loop_handler,
            mut main_to_peer_rx,
            ..
        } = setup(0, 0, cli).await;
        let mut main_loop_state = main_loop_handler.mutable();
        let genesis = Block::genesis(network);
        let block1 = block_with_num_puts(network, &genesis, 2, 3);
        let block2 = block_with_num_puts(network, &block1, 2, 3);
        let anchor = block_mmra_with_num_leafs(3, vec![]);
        main_loop_handler
            .global_state_lock
            .lock_guard_mut()
            .await
            .net
            .light_state_catch_up = Some(LightStateCatchUp {
            peer: PeerId::random(),
            anchor,
            requested_at: Timestamp::now(),
        });

        let mut requests_after = async |block: &Block| {
            main_loop_handler
                .handle_peer_task_message(
                    PeerTaskToMain::NewBlocks(vec![block.clone()]),
                    &mut main_loop_state,
                )
                .await
                .unwrap();
            let state = main_loop_handler.global_state_lock.lock_guard().await;
            assert_eq!(block.hash(), state.chain.tip_hash());
            let is_catching_up = state.net.light_state_catch_up.is_some();
            let is_synced = state.net.sync_status == SyncStatus::Synced;
            assert_ne!(is_catching_up, is_synced);
            let sent = std::iter::from_fn(|| main_to_peer_rx.try_recv().ok())
                .filter(|sent| !matches!(sent, MainToPeerTask::Block(_)))
                .collect_vec();
            (sent, is_catching_up)
        };

        let (sent, is_catching_up) = requests_after(&block1).await;
        let [MainToPeerTask::RequestBlockBatch { request, .. }] = sent.as_slice() else {
            panic!("Expected a request for blocks");
        };
        assert_eq!(vec![block1.hash(), genesis.hash()], request.known_blocks);
        assert_eq!(1, request.max_response_len);
        assert!(is_catching_up);

        let (sent_last, is_still_catching_up) = requests_after(&block2).await;
        assert!(matches!(
            sent_last.as_slice(),
            [MainToPeerTask::RequestBlockNotification]
        ));
        assert!(!is_still_catching_up);
    }

    #[apply(shared_tokio_runtime)]
    async fn tip_search_is_restarted_when_the_chosen_peer_is_lost_or_refuses() {
        use neptune_primitives::difficulty_control::ProofOfWork;
        use num_traits::Zero;

        use crate::state::tip_search::TipCandidate;

        let network = Network::Main;
        let [chosen_peer, other_peer] = [(); 2].map(|()| PeerId::random());
        for (message, is_restarted) in [
            (PeerTaskToMain::DroppedPeer(chosen_peer), true),
            (PeerTaskToMain::ArchivalMutatorSetRefused(chosen_peer), true),
            (PeerTaskToMain::DroppedPeer(other_peer), false),
            (PeerTaskToMain::ArchivalMutatorSetRefused(other_peer), false),
        ] {
            let TestSetup {
                mut main_loop_handler,
                mut main_to_peer_rx,
                ..
            } = setup(0, 0, cli_args::Args::default_with_network(network)).await;
            let mut main_loop_state = main_loop_handler.mutable();

            let block = Block::genesis(network);
            let candidate = TipCandidate {
                parent_accumulator: block.mutator_set_accumulator_after().unwrap(),
                work_since_activation: ProofOfWork::zero(),
                block,
            };
            let mut tip_search = TipSearch::new(1);
            assert!(tip_search.offer(chosen_peer, candidate).is_some());
            main_loop_handler
                .global_state_lock
                .lock_guard_mut()
                .await
                .net
                .tip_search = Some(tip_search);

            main_loop_handler
                .handle_peer_task_message(message, &mut main_loop_state)
                .await
                .unwrap();
            let sent = main_to_peer_rx.try_recv();
            assert_eq!(is_restarted, matches!(sent, Ok(MainToPeerTask::RequestTip)));
            assert_eq!(is_restarted, sent.is_ok());

            let state = main_loop_handler.global_state_lock.lock_guard().await;
            let search_after = state.net.tip_search.as_ref().unwrap();
            assert_eq!(is_restarted, search_after.chosen().is_none());
        }
    }
}
