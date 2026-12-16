pub(crate) mod channel;

use std::cmp;
use std::marker::Unpin;
use std::net::SocketAddr;
use std::time::Duration;
use std::time::SystemTime;

use anyhow::bail;
use anyhow::Result;
use bincode::Options;
use futures::sink::Sink;
use futures::sink::SinkExt;
use futures::stream::TryStream;
use futures::stream::TryStreamExt;
use futures::FutureExt;
use libp2p::Multiaddr;
use libp2p::PeerId;
use neptune_archive::archival_state::ArchivalState;
use neptune_consensus::block::block_header::BlockHeader;
use neptune_consensus::block::block_header::BlockHeaderWithBlockHashWitness;
use neptune_consensus::block::block_header::HeaderToBlockHashWitness;
use neptune_consensus::block::Block;
use neptune_consensus::chaintx::link_tx::LinkTx;
use neptune_consensus::consensus_rule_set::ConsensusRuleSet;
use neptune_consensus::transaction::transaction_kernel::TransactionConfirmabilityError;
use neptune_consensus::transaction::transaction_kernel::TransactionKernel;
use neptune_consensus::transaction::transaction_kernel::TransactionLustrationError;
use neptune_consensus::transaction::Transaction;
use neptune_mempool::recent_mutator_sets::RecentMutatorSets;
use neptune_mempool::transaction_kernel_id::Txid;
use neptune_mempool::transaction_proof_quality::TransactionProofQualityExt;
use neptune_mempool::tx_admission;
use neptune_mempool::tx_admission::TxAdmissionError;
use neptune_mutator_set::mutator_set_accumulator::MutatorSetAccumulator;
use neptune_mutator_set::removal_record::RemovalRecordValidityError;
use neptune_mutator_set::shared::NUM_TRIALS;
use neptune_p2p::block_proposal_notification::BlockProposalNotification;
use neptune_p2p::peer::archival_mutator_set_request::AmsRequestParty;
use neptune_p2p::peer::archival_mutator_set_request::ArchivalMutatorSetDownload;
use neptune_p2p::peer::archival_mutator_set_request::ArchivalMutatorSetFrame;
use neptune_p2p::peer::archival_mutator_set_request::ArchivalMutatorSetRequest;
use neptune_p2p::peer::archival_mutator_set_request::ARCHIVAL_MUTATOR_SET_FRAME_BYTES;
use neptune_p2p::peer::handshake_data::HandshakeData;
use neptune_p2p::peer::peer_block_notifications::PeerBlockNotification;
use neptune_p2p::peer::peer_info::PeerConnectionInfo;
use neptune_p2p::peer::peer_info::PeerInfo;
use neptune_p2p::peer::transfer_block::TransferBlock;
use neptune_p2p::peer::transfer_link_tx::TransferLinkTx;
use neptune_p2p::peer::BlockProposalRequest;
use neptune_p2p::peer::BlockRequestBatch;
use neptune_p2p::peer::BlockWithParentAccumulator;
use neptune_p2p::peer::ConnectionRefusedReason;
use neptune_p2p::peer::IssuedSyncChallenge;
use neptune_p2p::peer::MutablePeerState;
use neptune_p2p::peer::NegativePeerSanction;
use neptune_p2p::peer::PeerMessage;
use neptune_p2p::peer::PeerSanction;
use neptune_p2p::peer::PeerStanding;
use neptune_p2p::peer::PositivePeerSanction;
use neptune_p2p::peer::SyncChallenge;
use neptune_p2p::peer::SyncChallengeResponse;
use neptune_p2p::peer::TransferConnectionStatus;
use neptune_p2p::peer::ValidatedBlockRequestByHeight;
use neptune_primitives::block_height::BlockHeight;
use neptune_primitives::mast_hash::MastHash;
use neptune_primitives::timestamp::Timestamp;
use rand::rngs::StdRng;
use rand::RngExt;
use rand::SeedableRng;
use tasm_lib::triton_vm::prelude::Digest;
use tasm_lib::twenty_first::prelude::Mmr;
use tasm_lib::twenty_first::prelude::MmrMembershipProof;
use tasm_lib::twenty_first::util_types::mmr::mmr_accumulator::MmrAccumulator;
use tokio::select;
use tokio::sync::broadcast;
use tokio::sync::mpsc;
use tracing::debug;
use tracing::error;
use tracing::info;
use tracing::warn;

use crate::application::config::node_type::NodeType;
use crate::application::config::parser::multiaddr::multiaddr_to_socketaddr;
use crate::application::loops::connect_to_peers::close_peer_connected_callback;
use crate::application::loops::main_loop::MAX_NUM_DIGESTS_IN_BATCH_REQUEST;
use crate::application::loops::peer_loop::channel::MainToPeerTask;
use crate::application::loops::peer_loop::channel::PeerTaskToMain;
use crate::application::loops::peer_loop::channel::PeerTaskToMainLinkTx;
use crate::application::loops::peer_loop::channel::PeerTaskToMainTransaction;
use crate::application::loops::sync_loop::rapid_block_download::truncate_auth_path;
use crate::application::loops::sync_loop::synchronization_bit_mask::SynchronizationBitMask;
use crate::application::network::frame_codec::OversizedFrame;
use crate::application::network::observed_ips::attributable_ip;
use crate::macros::fn_name;
use crate::macros::log_slow_scope;
use crate::state::mining::block_proposal::BlockProposalRejectError;
use crate::state::pending_requests::AnnouncedObject;
use crate::state::pending_requests::Announcer;
use crate::state::pending_requests::BLOCK_REQUEST_TIMEOUT;
use crate::state::sync_status::SyncStatus;
use crate::state::tip_search::TipCandidate;
use crate::state::GlobalState;
use crate::state::GlobalStateLock;

const STANDARD_BLOCK_BATCH_SIZE: usize = 35;

/// The least time between two requests to a peer for a batch of blocks, when
/// catching up.
const BLOCK_BATCH_REQUEST_INTERVAL: Duration = Duration::from_millis(2500);
const MAX_PEER_LIST_LENGTH: usize = 10;

/// A batch response and request must carry at least this many blocks.
const MINIMUM_BLOCK_BATCH_SIZE: usize = 1;

/// The window over which blocks served to one peer are counted.
const BLOCK_SERVING_WINDOW: Duration = Duration::from_secs(60);

/// Maximum size in bytes for a single block during fork reconciliation. Blocks
/// larger than this are rejected to prevent RAM exhaustion attacks.
///
/// This constant is defined for the peer to heuristically enforce a safe upper
/// bound as a matter of policy, and does not have to determine which consensus
/// rule set we are on to get an exact value. Note that this policy is only
/// enforced during fork reconciliation -- in particular, it does not contribute
/// to block (in)validity as defined in [`Block::validate`].
const MAX_BLOCK_SIZE_IN_FORK_RECONCILIATION: usize =
    2 * 8 * ConsensusRuleSet::HardforkAlpha.max_block_size();

/// Maximum size of a single announcement, in BFieldElements. Typical encrypted
/// UTXO notifications are ~400 BFEs. This limit provides headroom while
/// preventing DoS via oversized announcements.
///
/// Note that this limit is enforced as a policy for relaying transactions, and
/// not affect block (in)validity.
pub(crate) const MAX_ANNOUNCEMENT_MESSAGE_SIZE: usize = 4096;

const KEEP_CONNECTION_ALIVE: bool = false;
const DISCONNECT_CONNECTION: bool = true;

pub type PeerStandingNumber = i32;

/// Whether an error from the peer stream signals that the underlying
/// connection is gone, as opposed to a message that could not be decoded.
///
/// Both codecs in use report decoding failures as
/// [`InvalidData`](std::io::ErrorKind::InvalidData); any other I/O error stems
/// from the transport.
fn is_transport_error(err: &(dyn std::error::Error + 'static)) -> bool {
    err.downcast_ref::<std::io::Error>()
        .is_some_and(|e| e.kind() != std::io::ErrorKind::InvalidData)
}

/// The peer refused the connection.
#[derive(Debug, thiserror::Error)]
#[error("peer refused the connection: {0:?}")]
pub(crate) struct PeerRefused(pub(crate) ConnectionRefusedReason);

/// The most hashes, as a power of two, this node spends on a request for a
/// peer's archival mutator set, whatever the peer announces.
const MAX_ARCHIVAL_MUTATOR_SET_WORK: u8 = 27;

/// How long a peer may take to send one frame of its archival mutator set. Long
/// enough for a slow connection, as starting over is expensive for both sides.
const ARCHIVAL_MUTATOR_SET_FRAME_TIMEOUT: Timestamp = Timestamp::minutes(10);

/// The most bytes a streamed archival mutator set can take with the leaf
/// counts of the given accumulator.
fn archival_mutator_set_max_stream_len(expected: &MutatorSetAccumulator) -> u64 {
    let num_additions = expected.aocl.num_leafs();
    let num_chunks = expected.swbf_inactive.num_leafs();
    // 41 * num_additions: Size of all additions
    // 4 * NUM_TRIALS * num_additions: max size of all Bloom filter indices
    // 16 * num_chunks: Per-chunk overhead (tag and length indicator)
    // 4MiB active window, length prefix, sync label
    (41 + 4 * u64::from(NUM_TRIALS)) * num_additions + 16 * num_chunks + 4 * 1024 * 1024
}

/// Handles messages from peers via TCP
///
/// also handles messages from main task over the main-to-peer-tasks broadcast
/// channel.
#[derive(Debug)]
pub struct PeerLoopHandler {
    to_main_tx: mpsc::Sender<PeerTaskToMain>,
    global_state_lock: GlobalStateLock,
    peer_id: PeerId,
    peer_address: Multiaddr,
    peer_handshake_data: HandshakeData,
    inbound_connection: bool,

    /// Whether transactions should be announced, or sent to, this peer.
    peer_tx_relay: bool,

    rng: StdRng,

    /// Blocks served to this peer in the window starting at
    /// `blocks_served_since`.
    blocks_served: u32,
    blocks_served_since: SystemTime,

    #[cfg(test)]
    mock_now: Option<Timestamp>,
}

impl PeerLoopHandler {
    pub(crate) fn new(
        to_main_tx: mpsc::Sender<PeerTaskToMain>,
        global_state_lock: GlobalStateLock,
        peer_id: PeerId,
        peer_address: Multiaddr,
        peer_handshake_data: HandshakeData,
        inbound_connection: bool,
    ) -> Self {
        Self {
            to_main_tx,
            global_state_lock,
            peer_id,
            peer_address,
            peer_handshake_data,
            inbound_connection,
            peer_tx_relay: peer_handshake_data.relays_transactions(),
            rng: StdRng::from_rng(&mut rand::rng()),
            blocks_served: 0,
            blocks_served_since: SystemTime::UNIX_EPOCH,
            #[cfg(test)]
            mock_now: None,
        }
    }

    /// This node, as a request for an archival mutator set identifies it.
    async fn own_ams_part(&self) -> AmsRequestParty {
        let net = &self.global_state_lock.lock_guard().await.net;
        AmsRequestParty {
            instance_id: net.instance_id,
            peer_id: net.own_peer_id,
        }
    }

    /// The peer, as a request for an archival mutator set identifies it.
    fn peer_ams_party(&self) -> AmsRequestParty {
        AmsRequestParty {
            instance_id: self.peer_handshake_data.instance_id,
            peer_id: self.peer_id,
        }
    }

    /// The message that notifies the connected peer of `block`, in the form
    /// its version understands.
    fn block_notification(&self, block: &Block) -> PeerMessage {
        if self.peer_handshake_data.version.announces_blocks_with_pow() {
            let with_witness = BlockHeaderWithBlockHashWitness::new(
                *block.header(),
                HeaderToBlockHashWitness::from(block),
            );
            PeerMessage::BlockNotificationWithPowWitness(Box::new(with_witness))
        } else {
            PeerMessage::BlockNotification(block.into())
        }
    }

    /// If this node is blocks-only, whether to disconnect for the transaction
    /// or announcement received. Peers that were told not to send it are
    /// punished and disconnected; older peers are ignored.
    async fn refuses_transactions(&self) -> Result<Option<bool>> {
        if !self.global_state_lock.cli().blocks_only {
            return Ok(None);
        }

        if self.peer_handshake_data.version.honors_tx_relay_flag() {
            warn!("Peer sent a transaction or its announcement to this blocks-only node");
            self.punish(NegativePeerSanction::UnwantedMessage).await?;
            Ok(Some(DISCONNECT_CONNECTION))
        } else {
            debug!("Ignoring transaction or its announcement; this node is blocks-only");
            Ok(Some(KEEP_CONNECTION_ALIVE))
        }
    }

    /// The connected peer, as the announcer of an object it has notified us
    /// about.
    fn announcer(&self) -> Announcer {
        Announcer {
            peer: self.peer_id,
            inbound: self.inbound_connection,
            verified: false,
        }
    }

    fn now(&self) -> Timestamp {
        #[cfg(not(test))]
        {
            Timestamp::now()
        }
        #[cfg(test)]
        {
            self.mock_now.unwrap_or(Timestamp::now())
        }
    }

    /// [`Self::now`] as a [`SystemTime`].
    fn system_time(&self) -> SystemTime {
        SystemTime::UNIX_EPOCH + std::time::Duration::from_millis(self.now().to_millis())
    }

    /// Whether `count` more blocks may be served to this peer now. If the limit
    /// is exceeded, the peer is punished.
    async fn may_serve_blocks(&mut self, count: u32) -> Result<bool> {
        let now = self.system_time();
        if now
            .duration_since(self.blocks_served_since)
            .is_ok_and(|elapsed| elapsed >= BLOCK_SERVING_WINDOW)
        {
            self.blocks_served_since = now;
            self.blocks_served = 0;
        }
        let budget = self.global_state_lock.cli().max_blocks_served_per_minute;
        if self.blocks_served + count > budget {
            self.punish(NegativePeerSanction::ExcessiveBlockRequests)
                .await?;
            return Ok(false);
        }
        self.blocks_served += count;
        Ok(true)
    }

    /// Send the tip to the peer if it is the requested block. Otherwise, and if
    /// the tip is the genesis block, send nothing.
    async fn serve_tip_if<S>(
        &self,
        is_requested: impl Fn(&Block) -> bool,
        peer: &mut S,
    ) -> Result<()>
    where
        S: Sink<PeerMessage> + Unpin,
        <S as Sink<PeerMessage>>::Error: std::error::Error + Sync + Send + 'static,
    {
        let tip = {
            let state = self.global_state_lock.lock_guard().await;
            let tip = state.chain.tip();
            let is_transferable = !tip.header().height.is_genesis();
            (is_transferable && is_requested(tip)).then(|| tip.to_owned())
        };
        match tip {
            Some(tip) => {
                let tip = Box::new(tip.try_into()?);
                peer.send(PeerMessage::Block(tip)).await?;
            }
            None => debug!("Peer requested block that is not stored"),
        }

        Ok(())
    }

    /// Request all announced objects whose turn it is to be requested from this
    /// peer.
    async fn request_due_objects<S>(&mut self, peer: &mut S) -> Result<()>
    where
        S: Sink<PeerMessage> + Unpin,
        <S as Sink<PeerMessage>>::Error: std::error::Error + Sync + Send + 'static,
    {
        let due = self
            .global_state_lock
            .pending_requests()
            .due_requests(self.peer_id, self.system_time());
        for object in due {
            debug!("Requesting {object:?}, which was announced earlier");
            let request = match object {
                AnnouncedObject::Block { height, .. } => PeerMessage::BlockRequestByHeight(height),
                AnnouncedObject::BlockProposal(body_mast_hash) => {
                    PeerMessage::BlockProposalRequest(BlockProposalRequest::new(body_mast_hash))
                }
                AnnouncedObject::Transaction { txid, .. } => PeerMessage::TransactionRequest(txid),
                AnnouncedObject::LinkTransaction { txid, .. } => PeerMessage::LinkTxRequest(txid),
            };
            peer.send(request).await?;
        }

        // Fetch the stalls this peer is responsible for
        let stalls = self
            .global_state_lock
            .pending_requests()
            .take_stalls(self.peer_id);
        for _ in 0..stalls {
            self.punish(NegativePeerSanction::StalledRequest).await?;
        }

        Ok(())
    }

    /// Punish a peer for bad behavior.
    ///
    /// Return `Err` if the peer in question is (now) banned.
    async fn punish(&self, reason: NegativePeerSanction) -> Result<()> {
        warn!("Punishing peer {} for {reason}", self.peer_id);
        let sanction_result = self
            .global_state_lock
            .peers()
            .sanction(self.peer_id, PeerSanction::Negative(reason))
            .ok_or_else(|| anyhow::anyhow!("Could not read peer map."))?;

        if let Err(err) = sanction_result {
            warn!("Banning peer: {err}");
            let _ = self
                .to_main_tx
                .send(PeerTaskToMain::Ban(self.peer_id))
                .await;
        }

        sanction_result.map_err(|err| anyhow::anyhow!("Banning peer: {err}"))
    }

    /// Reward a peer for good behavior.
    ///
    /// Return `Err` if the peer in question is banned.
    fn reward(&self, reason: PositivePeerSanction) -> Result<()> {
        debug!("Rewarding peer {} for {:?}", self.peer_id, reason);
        let Some(sanction_result) = self
            .global_state_lock
            .peers()
            .sanction(self.peer_id, PeerSanction::Positive(reason))
        else {
            error!("Could not read peer map.");
            return Ok(());
        };
        if sanction_result.is_err() {
            error!("Cannot reward banned peer");
        }

        sanction_result.map_err(|err| anyhow::anyhow!("Cannot reward banned peer: {err}"))
    }

    /// Construct an anchor-authenticated block response, with blocks and their
    /// MMR membership proofs relative to a specified anchor.
    ///
    /// Membership proofs are guaranteed to be valid against the provided
    /// anchor.
    ///
    /// Returns `None` if any block cannot be authenticated relative to the
    /// anchor, or a block height of the response exceeds own tip height.
    async fn anchor_authenticated_block_response(
        state: &GlobalState,
        blocks: Vec<Block>,
        anchor: &MmrAccumulator,
    ) -> Option<Vec<(TransferBlock, MmrMembershipProof)>> {
        let own_tip_height = state.chain.tip().header().height;
        let block_heights_match_anchor = blocks
            .iter()
            .all(|bl| bl.header().height < anchor.num_leafs().into());
        let block_heights_known = blocks.iter().all(|bl| bl.header().height <= own_tip_height);
        if !block_heights_match_anchor || !block_heights_known {
            let max_block_height = match blocks.iter().map(|bl| bl.header().height).max() {
                Some(height) => height.to_string(),
                None => "None".to_owned(),
            };

            debug!("max_block_height: {max_block_height}");
            debug!("own_tip_height: {own_tip_height}");
            debug!("anchor.num_leafs(): {}", anchor.num_leafs());
            debug!("block_heights_match_anchor: {block_heights_match_anchor}");
            debug!("block_heights_known: {block_heights_known}");
            return None;
        }

        let ammr = state.chain.archival_state().archival_block_mmr.ammr();
        let own_num_leafs = ammr.num_leafs().await;

        // are we syncing, and do we have an authentication path for our
        // current tip relative to a bigger MMR? If so, use to append to
        // authentication paths if needed.
        let tip_auth_path = state.net.sync_anchor.as_ref().and_then(|sync_anchor| {
            sync_anchor
                .tip_auth_path
                .as_ref()
                .filter(|(tip_height, _)| tip_height.next().value() == own_num_leafs)
                .filter(|_| own_num_leafs <= sync_anchor.block_mmr.num_leafs())
                .map(|(_, auth_path)| (auth_path, sync_anchor.block_mmr.num_leafs()))
        });

        let mut ret = vec![];
        for block in blocks {
            let height: u64 = block.header().height.into();
            let own_auth_path = ammr.prove_membership_async(height).await;
            let mut mmr_mp = truncate_auth_path(&own_auth_path, height, anchor.num_leafs());

            // The anchor requires longer paths than the own block MMR
            // provides. Append the own path to one relative to the sync
            // anchor, which the requester's anchor may lie within.
            if mmr_mp.is_none() {
                if let Some((tip_auth_path, sync_anchor_num_leafs)) = tip_auth_path {
                    let stretched = ammr
                        .prove_membership_relative_to_larger_mmr(
                            height,
                            tip_auth_path,
                            sync_anchor_num_leafs,
                        )
                        .await;
                    mmr_mp = truncate_auth_path(&stretched, height, anchor.num_leafs());
                }
            }

            let mmr_mp = mmr_mp.filter(|auth_path| {
                auth_path.verify(height, block.hash(), &anchor.peaks(), anchor.num_leafs())
            })?;
            let block: TransferBlock = block.try_into().unwrap();
            ret.push((block, mmr_mp));
        }

        Some(ret)
    }

    /// Handle a block received while sync mode is active: establish everything
    /// about the block that can be established without its predecessor, then
    /// hand it to the sync loop through the main loop.
    ///
    /// If the authentication path is set, the caller *must* have ensured that
    /// it is valid against the node's syncing anchor.
    ///
    /// The caller must have established that sync mode is active; `champion`
    /// is the sync anchor's champion as read by the caller.
    async fn receive_sync_block(
        &mut self,
        block: Box<Block>,
        champion: (BlockHeader, Digest),
        auth_path: Option<MmrMembershipProof>,
    ) -> Result<()> {
        let network = self.global_state_lock.cli().network;
        let (champion_header, champion_digest) = champion;
        let champion_height = champion_header.height;
        let height = block.header().height;
        let digest = block.hash();

        // A block above the champion that does not extend it is
        // ignored below, so don't pay for verifying its proof.
        // Verification is the expensive part of handling a block,
        // and an unauthenticated peer decides when we do it.
        let extends_champion = block.header().prev_block_digest == champion_digest;
        if champion_height < height && !extends_champion {
            warn!(
                "Block {} / {:x} from peer {} is above the sync champion without \
                 extending it; ignoring without verifying its proof.",
                height, digest, self.peer_id
            );
            return Ok(());
        }

        // A block extending the champion has a known parent, so its header
        // and proof-of-work can be checked.
        if extends_champion
            && BlockHeaderWithBlockHashWitness::new(*block.header(), block.as_ref().into())
                .validate_against_parent(&champion_header, network)
                .is_err()
        {
            self.punish(NegativePeerSanction::InvalidBlock((height, digest)))
                .await?;
            return Ok(());
        }

        // Establish everything about the block that can be
        // established without its predecessor, before storing it.
        // Otherwise this path is open to a DOS attack. Validation
        // relative to the predecessor happens in the sync loop,
        // which is where the predecessor becomes known.
        //
        // Note that this leaves the block's place in the chain
        // unchecked: its `prev_block_digest` names a block we may
        // not have, and nothing here ties the block to the fork
        // being synced.
        //
        // No locks may be held here, since proof validation takes
        // milliseconds. If this block extends champion, the pow is checked
        // twice. And that is fine.
        let is_valid = block.has_own_proof_of_work(network)
            && block.solo_validate(self.now(), network).await.is_ok();
        if !is_valid {
            self.punish(NegativePeerSanction::InvalidBlock((height, digest)))
                .await?;
            return Ok(());
        }

        // Hold lock as state mutation must be atomic. But not across the send
        // below: the main loop takes the global lock to handle the message.
        let message = {
            let mut state_lock = self.global_state_lock.lock_guard_mut().await;
            let Some(sync_anchor) = &mut state_lock.net.sync_anchor else {
                // Handle race condition
                warn!("Sync status dropped while processing block. Discarding latest block received from peer");
                return Ok(());
            };

            // Recalculate under write lock. To avoid race conditions.
            let is_successor = block.header().prev_block_digest == sync_anchor.champion.1;
            let is_new_champion = sync_anchor.incoming_block_is_new_champion(height);
            if is_successor && is_new_champion {
                // Keep sync anchor up to date, and inform main loop about a new
                // tip-successor.
                sync_anchor.catch_up(*block.header(), digest);
                Some(PeerTaskToMain::NewSyncTarget(block))
            } else if is_new_champion {
                // The incoming block is the new champion but is not the
                // successor of the current tip. This happens when
                //  a) the peer sends new blocks out of order, or one of
                //     the intermediate blocks was dropped in transit;
                //     or
                //  b) the peer reorg'ed.
                // In either case, we can deal with the problem once
                // sync mode is done. So ignore for now.
                tracing::warn!(
                    "Block {} / {:x} from peer {} is new champion but not successor to tip; ignoring.",
                    height,
                    digest,
                    self.peer_id
                );
                None
            } else if is_successor {
                // Cannot happen.
                tracing::error!(
                    "Block {} / {:x} from peer {} is successor to tip but not new champion; ignoring. Cannot happen.",
                    height,
                    digest,
                    self.peer_id
                );
                None
            } else {
                // Inform main loop about a new middle block.
                Some(PeerTaskToMain::NewSyncBlock(block, self.peer_id, auth_path))
            }
        };

        if let Some(message) = message {
            self.to_main_tx.send(message).await?;
        }

        Ok(())
    }

    /// Log why a transaction cannot be confirmed, and pick the sanction that
    /// its sender has earned.
    fn sanction_for_inadmissible(
        kernel: &TransactionKernel,
        recent_mutator_sets: &RecentMutatorSets,
        rejection: TxAdmissionError,
    ) -> Option<NegativePeerSanction> {
        let txid = kernel.txid();
        match rejection {
            TxAdmissionError::HasCoinbase => {
                warn!("Received non-mined transaction with coinbase.");
                Some(NegativePeerSanction::NonMinedTransactionHasCoinbase)
            }
            TxAdmissionError::NegativeFee => {
                warn!("Received negative-fee transaction.");
                Some(NegativePeerSanction::TransactionWithNegativeFee)
            }
            TxAdmissionError::AlreadyKnown => {
                // Not held against the peer: the same transaction
                // is requested from several peers, so duplicates
                // arrive whenever more than one of them answers.
                warn!("Received transaction that was already known");
                None
            }
            TxAdmissionError::TooManyInputs
            | TxAdmissionError::TooManyOutputs
            | TxAdmissionError::TooManyAnnouncements => {
                warn!(
                    "Received transaction with TXID {txid} that exceeds the \
                     allowed limits, and can therefore never be mined."
                );
                Some(NegativePeerSanction::UnrelayableTransaction)
            }
            TxAdmissionError::TooOld => {
                // TODO: Consider punishing here
                warn!("Received too old tx");
                None
            }
            TxAdmissionError::Retired => {
                // Not held against the peer: the transaction may have been
                // worth relaying when it was sent, and the margin this node
                // applies is its own policy.
                warn!("Received tx that retires too soon to be held.");
                None
            }
            TxAdmissionError::FutureDated => {
                // TODO: Consider punishing here
                warn!(
                    "Received tx too far into the future. Got timestamp: {:?}",
                    kernel.timestamp
                );
                None
            }
            TxAdmissionError::NotConfirmable(error) => {
                warn!(
                    "Received unconfirmable transaction with TXID {txid}. \
                     Unconfirmable because:"
                );
                // Judged against the mutator set the transaction was built for.
                let mutator_set_accumulator = recent_mutator_sets
                    .mutator_set(kernel.mutator_set_hash)
                    .unwrap_or_else(|| recent_mutator_sets.tip_mutator_set());
                Some(Self::sanction_for_unconfirmable(
                    kernel,
                    mutator_set_accumulator,
                    error,
                ))
            }
            TxAdmissionError::CannotApplyToMutatorSet => {
                warn!("Cannot apply transaction to current mutator set.");
                warn!("Transaction ID: {txid}");
                Some(NegativePeerSanction::CannotApplyTransactionToMutatorSet)
            }
            TxAdmissionError::Lustration(
                TransactionLustrationError::MissingLustrationAnnouncement,
            ) => {
                warn!("Missing lustration announcement in incoming transaction");
                Some(NegativePeerSanction::MissingLustrationAnnouncement)
            }
            TxAdmissionError::Lustration(_) => {
                warn!("Invalid transaction");
                Some(NegativePeerSanction::InvalidTransaction)
            }
            TxAdmissionError::LustrationsWouldMakeCounterNegative => {
                warn!("Rejecting transaction that would make lustration counter negative");
                Some(NegativePeerSanction::LustrationsWouldMakeCounterNegative)
            }
            TxAdmissionError::NotYetActive => {
                debug!("Ignoring link transaction received before activation");
                None
            }
            TxAdmissionError::NotSynced => {
                debug!("Transaction {txid} is not synced to the tip");
                None
            }
            TxAdmissionError::SpentSinceSync(index) => {
                debug!(
                    "Input {index} of transaction {txid} was spent by a block mined after the \
                     transaction was built"
                );
                Some(NegativePeerSanction::DoubleSpendingTransaction)
            }
            TxAdmissionError::Invalid => {
                warn!("Received invalid tx");
                Some(NegativePeerSanction::InvalidTransaction)
            }
        }
    }

    fn sanction_for_unconfirmable(
        kernel: &TransactionKernel,
        mutator_set_accumulator: &MutatorSetAccumulator,
        error: TransactionConfirmabilityError,
    ) -> NegativePeerSanction {
        match error {
            TransactionConfirmabilityError::InvalidRemovalRecord(index) => {
                warn!("invalid removal record (at index {index})");
                let invalid_removal_record = &kernel.inputs[index];
                debug!(
                    "Absolute index set of removal record {index}: {:?}",
                    invalid_removal_record.absolute_indices
                );
                match invalid_removal_record.validate_inner(mutator_set_accumulator) {
                    Ok(_) => (),
                    Err(RemovalRecordValidityError::MismatchedChunkIndices) => {
                        debug!(
                            "invalid because the authenticated chunks are not the ones the \
                             indices require: some are missing or superfluous"
                        );
                    }
                    Err(RemovalRecordValidityError::InvalidSwbfiMmrMp { chunk_index }) => {
                        debug!(
                            "invalid because membership proof for chunk index {chunk_index} is \
                             invalid"
                        );
                    }
                    Err(RemovalRecordValidityError::DuplicateChunkIndex { chunk_index }) => {
                        debug!("invalid because chunk index {chunk_index} occurs more than once");
                    }
                }

                NegativePeerSanction::UnconfirmableTransaction
            }
            TransactionConfirmabilityError::DuplicateInputs => {
                warn!("duplicate inputs");
                NegativePeerSanction::DoubleSpendingTransaction
            }
            TransactionConfirmabilityError::AlreadySpentInput(index) => {
                warn!("already spent input (at index {index})");
                NegativePeerSanction::DoubleSpendingTransaction
            }
            TransactionConfirmabilityError::RemovalRecordUnpackFailure => {
                warn!("Failed to unpack removal records");
                NegativePeerSanction::InvalidTransaction
            }
        }
    }

    /// Handle validation and send all blocks to the main task if they're all
    /// valid. Use with a list of blocks or a single block. When the
    /// `received_blocks` is a list, the parent of the `i+1`th block in the
    /// list is the `i`th block. The parent of element zero in this list is
    /// `parent_of_first_block`.
    ///
    /// # Return Value
    ///  - `Err` when the connection should be closed;
    ///  - `Ok(None)` if some block is invalid
    ///  - `Ok(None)` if the last block has insufficient cumulative PoW and we
    ///    are not syncing;
    ///  - `Ok(None)` if the last block has insufficient height and we are
    ///    syncing;
    ///  - `Ok(Some(block_height))` otherwise, referring to the block with the
    ///    highest height in the batch.
    ///
    /// A return value of Ok(Some(_)) means that the message was passed on to
    /// main loop.
    ///
    /// # Locking
    ///   * Acquires `global_state_lock` for read.
    ///
    /// # Panics
    ///
    ///  - Panics if called with the empty list.
    async fn handle_blocks(
        &mut self,
        received_blocks: Vec<Block>,
        parent_of_first_block: Block,
    ) -> Result<Option<BlockHeight>> {
        debug!(
            "attempting to validate {} {}",
            received_blocks.len(),
            if received_blocks.len() == 1 {
                "block"
            } else {
                "blocks"
            }
        );
        let network = self.global_state_lock.cli().network;
        let now = self.now();
        debug!("validating with respect to current timestamp {now}");
        let mut previous_block = &parent_of_first_block;

        for new_block in &received_blocks {
            let new_block_has_proof_of_work =
                new_block.has_proof_of_work(network, previous_block.header());
            debug!("new block has proof of work? {new_block_has_proof_of_work}");
            if !new_block_has_proof_of_work {
                warn!(
                    "Received invalid proof-of-work for block of height {} from peer with IP {}",
                    new_block.kernel.header.height, self.peer_id
                );
                warn!("Difficulty is {}.", previous_block.kernel.header.difficulty);
                warn!(
                    "Proof of work should be {:x} (or more) but was {:x}.",
                    previous_block.kernel.header.difficulty.target(),
                    new_block.hash()
                );
                self.punish(NegativePeerSanction::InvalidBlock((
                    new_block.kernel.header.height,
                    new_block.hash(),
                )))
                .await?;
                warn!("Failed to validate block due to insufficient PoW");
                return Ok(None);
            }

            let new_block_is_valid = new_block.is_valid(previous_block, now, network).await;
            debug!("new block is valid? {new_block_is_valid}");
            if !new_block_is_valid {
                warn!(
                    "Received invalid block of height {} from peer with IP {}",
                    new_block.kernel.header.height, self.peer_id
                );
                self.punish(NegativePeerSanction::InvalidBlock((
                    new_block.kernel.header.height,
                    new_block.hash(),
                )))
                .await?;
                warn!("Failed to validate block: invalid block");
                return Ok(None);
            }
            debug!(
                "Block with height {} is valid. mined: {}",
                new_block.kernel.header.height,
                new_block.kernel.header.timestamp.standard_format()
            );

            previous_block = new_block;
        }

        self.pass_valid_blocks_to_main_loop(received_blocks).await
    }

    /// Send the blocks to the main loop if the last one is more canonical than
    /// the tip, and reward the peer for them.
    ///
    /// The blocks must be valid, and each must be the parent of the next one.
    ///
    /// # Return Value
    ///  - `Ok(Some(block_height))` with the height of the last block, if the
    ///    blocks were sent to the main loop;
    ///  - `Ok(None)` if they were not.
    ///
    /// # Panics
    ///
    ///  - Panics if called with the empty list.
    async fn pass_valid_blocks_to_main_loop(
        &mut self,
        received_blocks: Vec<Block>,
    ) -> Result<Option<BlockHeight>> {
        // Every received block is valid, so whoever served them delivered what
        // they announced.
        {
            let mut pending_requests = self.global_state_lock.pending_requests();
            for block in &received_blocks {
                pending_requests.resolve(&AnnouncedObject::Block {
                    hash: block.hash(),
                    height: block.header().height,
                });
            }
        }

        // evaluate the fork choice rule
        debug!("Checking last block's canonicity ...");
        let last_block = received_blocks.last().unwrap();
        let (is_canonical, is_tip) = self
            .global_state_lock
            .lock(|state| {
                (
                    state.incoming_block_is_more_canonical(last_block),
                    state.chain.tip().hash() == last_block.hash(),
                )
            })
            .await;
        let last_block_height = last_block.header().height;
        if is_tip {
            // The same block may be requested from several peers, so it
            // might arrive after another peer's copy became tip.
            info!("Received block of height {last_block_height} that is already our tip.");
            return Ok(None);
        }
        if !is_canonical {
            warn!(
                "Received {} blocks from peer but incoming blocks are less \
            canonical than current tip.",
                received_blocks.len()
            );
            return Ok(None);
        }

        // Send the new blocks to the main task which handles the state update
        // and storage to the database.
        let number_of_received_blocks = received_blocks.len();
        self.to_main_tx
            .send(PeerTaskToMain::NewBlocks(received_blocks))
            .await?;
        debug!(
            "Updated block info by block from peer. block height {}",
            last_block_height
        );

        // Valuable, new, hard-to-produce information. Reward peer.
        self.reward(PositivePeerSanction::ValidBlocks(number_of_received_blocks))?;

        Ok(Some(last_block_height))
    }

    /// Take a single block received from a peer and (attempt to) find a path
    /// between the received block and a common ancestor stored in the blocks
    /// database. Once such a path is found, the list of blocks is passed to
    /// [`Self::handle_blocks`].
    ///
    /// This function attempts to find the parent of the received block, either
    /// by searching the database or by requesting it from a peer.
    ///  - If the parent is not stored, it is requested from the peer and the
    ///    received block is pushed to the fork reconciliation list for later
    ///    handling by this function. The fork reconciliation list starts out
    ///    empty, but grows as more parents are requested and transmitted.
    ///  - If the parent is found in the database, a) block handling continues:
    ///    the entire list of fork reconciliation blocks are passed down the
    ///    pipeline, potentially leading to a state update; and b) the fork
    ///    reconciliation list is cleared.
    ///
    /// # Locking:
    ///
    ///   * Acquires `global_state_lock` for read.
    ///
    /// # Return Value
    ///
    ///  - Err(_) if something unexpected went wrong.
    ///  - Ok(None) if no state changes were applied, not counting populating
    ///    the `fork_reconciliation_blocks`. This may be due to an error or due
    ///    to not enough information.
    ///  - Ok(Some(block_height)) if a path of blocks was found and found valid
    ///    and passed on to the main loop. In this case, `block_height` is the
    ///    highest block processed.
    async fn try_ensure_path<S>(
        &mut self,
        received_block: Box<Block>,
        peer: &mut S,
        peer_state: &mut MutablePeerState,
    ) -> Result<Option<BlockHeight>>
    where
        S: Sink<PeerMessage> + TryStream<Ok = PeerMessage> + Unpin,
        <S as Sink<PeerMessage>>::Error: std::error::Error + Sync + Send + 'static,
        <S as TryStream>::Error: std::error::Error,
    {
        // Check block size to prevent RAM exhaustion attacks. Estimate size
        // using bincode serialization which matches network format.
        let block_size = bincode::DefaultOptions::new()
            .serialized_size(received_block.as_ref())
            .unwrap_or(usize::MAX as u64) as usize;

        // Reject individual blocks that are too large
        if block_size > MAX_BLOCK_SIZE_IN_FORK_RECONCILIATION {
            warn!(
                "Received oversized block during fork reconciliation: {} bytes (max: {} bytes)",
                block_size, MAX_BLOCK_SIZE_IN_FORK_RECONCILIATION
            );
            self.punish(NegativePeerSanction::OversizedBlock).await?;
            peer_state.fork_reconciliation_blocks.clear();
            return Ok(None);
        }

        // Early check if block is already known.
        if peer_state.fork_reconciliation_blocks.is_empty() {
            let known = self
                .global_state_lock
                .lock_guard()
                .await
                .is_known_block(received_block.hash())
                .await;
            if known {
                debug!(
                    "Received known block of height {}.",
                    received_block.header().height
                );
                self.global_state_lock
                    .pending_requests()
                    .resolve(&AnnouncedObject::Block {
                        hash: received_block.hash(),
                        height: received_block.header().height,
                    });
                return Ok(None);
            }
        }

        if self.global_state_lock.cli().node_type == NodeType::Light {
            return self
                .try_connect_to_recent_tips(*received_block, peer, peer_state)
                .await;
        }

        // Does the received block match the fork reconciliation list?
        if let Some(successor) = peer_state.fork_reconciliation_blocks.last() {
            let network = self.global_state_lock.cli().network;

            // PoW first, since it's expensive to fabricate.
            if !successor.has_proof_of_work(network, received_block.header()) {
                let (height, hash) = (successor.header().height, successor.hash());
                warn!(
                    "Fork reconciliation failed after receiving {} blocks: successor of received block has insufficient proof of work",
                    peer_state.fork_reconciliation_blocks.len() + 1
                );
                self.punish(NegativePeerSanction::InvalidBlock((height, hash)))
                    .await?;
                peer_state.fork_reconciliation_blocks.clear();
                return Ok(None);
            }

            let valid = successor
                .is_valid(received_block.as_ref(), self.now(), network)
                .await;
            if !valid {
                let (height, hash) = (successor.header().height, successor.hash());
                warn!(
                        "Fork reconciliation failed after receiving {} blocks: successor of received block is invalid",
                        peer_state.fork_reconciliation_blocks.len() + 1
                    );
                self.punish(NegativePeerSanction::InvalidBlock((height, hash)))
                    .await?;
                peer_state.fork_reconciliation_blocks.clear();
                return Ok(None);
            }
        }

        // Are we running out of RAM?
        let too_many_blocks = peer_state.fork_reconciliation_blocks.len() + 1
            >= self.global_state_lock.cli().sync_mode_threshold;
        if too_many_blocks {
            warn!(
                "Fork reconciliation failed after receiving {} blocks: block count exceeds sync mode threshold",
                peer_state.fork_reconciliation_blocks.len() + 1
            );
        }

        // Too many blocks: abort!
        if too_many_blocks {
            self.punish(NegativePeerSanction::ForkResolutionError((
                received_block.header().height,
                peer_state.fork_reconciliation_blocks.len() as u16,
                received_block.hash(),
            )))
            .await?;
            peer_state.fork_reconciliation_blocks = vec![];
            return Ok(None);
        }

        // otherwise, append
        peer_state.fork_reconciliation_blocks.push(*received_block);

        // Try fetch parent
        let received_block_header = *peer_state
            .fork_reconciliation_blocks
            .last()
            .unwrap()
            .header();

        let parent_digest = received_block_header.prev_block_digest;
        let parent_height = received_block_header.height.previous()
            .expect("transferred block must have previous height because genesis block cannot be transferred");
        debug!("Try ensure path: fetching parent block");
        let parent_block = self
            .global_state_lock
            .lock_guard()
            .await
            .chain
            .archival_state()
            .get_block(parent_digest)
            .await?;
        debug!(
            "Completed parent block fetching from DB: {}",
            if parent_block.is_some() {
                "found".to_string()
            } else {
                "not found".to_string()
            }
        );

        // If parent is not known (but not genesis) request it.
        let Some(parent_block) = parent_block else {
            if parent_height.is_genesis() {
                peer_state.fork_reconciliation_blocks.clear();
                self.punish(NegativePeerSanction::DifferentGenesis).await?;
                return Ok(None);
            }
            debug!(
                "Parent not known: Requesting previous block with height {} from peer",
                parent_height
            );

            peer.send(PeerMessage::BlockRequestByHash(parent_digest))
                .await?;

            return Ok(None);
        };

        // We want to treat the received fork reconciliation blocks (plus the
        // received block) in reverse order, from oldest to newest, because
        // they were requested from high to low block height.
        let mut new_blocks = peer_state.fork_reconciliation_blocks.clone();
        new_blocks.reverse();

        // Reset the fork resolution state since we got all the way back to a
        // block that we have.
        let fork_reconciliation_event = !peer_state.fork_reconciliation_blocks.is_empty();
        peer_state.fork_reconciliation_blocks.clear();

        let Some(new_block_height) = self.handle_blocks(new_blocks, parent_block).await? else {
            // Handling blocks was unsuccessful. Function `handle_blocks` takes
            // care of punishment. Nothing left to do here but return and keep
            // the connection open.
            return Ok(None);
        };

        // If `BlockNotification` was received during a block reconciliation
        // event, then the peer might have one (or more (unlikely)) blocks that
        // we do not have. We should thus request those blocks.
        if fork_reconciliation_event && peer_state.highest_shared_block_height > new_block_height {
            peer.send(PeerMessage::BlockRequestByHeight(
                peer_state.highest_shared_block_height,
            ))
            .await?;
        }

        Ok(Some(new_block_height))
    }

    /// Validate the last block of a path through its chain proof, if the
    /// received block is what makes the mutator set after its parent known.
    /// Punish the peer if the block is invalid.
    ///
    /// The path runs from its last block backwards, and the received block is
    /// the parent of its final element. If the path is empty, the received
    /// block is itself the last block. The accumulator is the one after the
    /// received block's parent, if known.
    ///
    /// Returns false iff a block is invalid.
    async fn validate_last_of_path(
        &self,
        path: &[Block],
        received_block: &Block,
        parent_accumulator: Option<&MutatorSetAccumulator>,
    ) -> Result<bool> {
        let (last, accumulator) = match (path, parent_accumulator) {
            ([], Some(accumulator)) => (received_block, Ok(accumulator.to_owned())),
            ([last], _) => (last, received_block.mutator_set_accumulator_after()),
            _ => return Ok(true),
        };

        let network = self.global_state_lock.cli().network;
        let validation = match accumulator {
            Ok(accumulator) => last
                .validate_tip_with_chain_proof(&accumulator, self.now(), network)
                .await
                .map(|_| ()),
            Err(e) => Err(e.into()),
        };
        let Err(e) = validation else {
            return Ok(true);
        };

        let height = last.header().height;
        warn!("Received invalid block of height {height}: {e}");
        self.punish(NegativePeerSanction::InvalidBlock((height, last.hash())))
            .await?;

        Ok(false)
    }

    /// Take a block received from a peer and (attempt to) find a path from one
    /// of the recent tips to it, without reading any blocks from disk.
    ///
    /// If the parent is not a recent tip, it is requested from the peer, and
    /// the received block is kept in the fork reconciliation list until then.
    /// Once a path is found, its blocks are passed to the main loop.
    ///
    /// Only the last block of the path is validated, through its chain proof.
    /// It names its ancestors by their hashes, and they are valid if it is.
    ///
    /// If the path would lead below the recent tips, or be longer than the sync
    /// mode threshold, no more blocks are requested. The peer is not punished,
    /// as such a path can belong to the canonical chain. The main loop is told
    /// if it ends with a valid block that has more work than the own tip.
    ///
    /// # Locking:
    ///
    ///   * Acquires `global_state_lock` for read.
    ///
    /// # Return Value
    ///
    ///  - `Ok(Some(block_height))` with the height of the last block of the
    ///    path, if the path was passed to the main loop;
    ///  - `Ok(None)` otherwise.
    async fn try_connect_to_recent_tips<S>(
        &mut self,
        received_block: Block,
        peer: &mut S,
        peer_state: &mut MutablePeerState,
    ) -> Result<Option<BlockHeight>>
    where
        S: Sink<PeerMessage> + TryStream<Ok = PeerMessage> + Unpin,
        <S as Sink<PeerMessage>>::Error: std::error::Error + Sync + Send + 'static,
        <S as TryStream>::Error: std::error::Error,
    {
        let network = self.global_state_lock.cli().network;
        let header = *received_block.header();
        if header.height < ConsensusRuleSet::epsilon_activation_block_height(network) {
            warn!(
                "Ignoring block of height {}: a light node cannot validate blocks this old",
                header.height
            );
            return Ok(None);
        }

        let path = &mut peer_state.fork_reconciliation_blocks;
        if path
            .last()
            .is_some_and(|child| child.header().prev_block_digest != received_block.hash())
        {
            debug!("Ignoring block that is not the requested parent");
            return Ok(None);
        }

        let (parent_accumulator, oldest_height) = {
            let state = self.global_state_lock.lock_guard().await;
            let recent = state.chain.recent_mutator_sets();
            let num_ancestors = recent.num_ancestors() as u64;
            (
                recent.mutator_set_by_block_digest(header.prev_block_digest),
                state
                    .chain
                    .tip_height()
                    .value()
                    .saturating_sub(num_ancestors),
            )
        };

        let is_valid = self
            .validate_last_of_path(path, &received_block, parent_accumulator.as_ref())
            .await?;
        if !is_valid {
            path.clear();
            return Ok(None);
        }

        path.push(received_block);

        if parent_accumulator.is_none() {
            let parent_height = header.height.value() - 1;
            let sync_mode_threshold = self.global_state_lock.cli().sync_mode_threshold as u64;
            let requestable = oldest_height..oldest_height + sync_mode_threshold;
            if requestable.contains(&parent_height) {
                peer.send(PeerMessage::BlockRequestByHash(header.prev_block_digest))
                    .await?;
                return Ok(None);
            }

            // The last block is validated once its parent is received.
            let is_validated = path.len() > 1;
            let last = path.swap_remove(0);
            path.clear();
            let (height, hash) = (last.header().height, last.hash());
            warn!("Cannot connect block {height} / {hash:x} to the recent tips.");
            self.global_state_lock
                .pending_requests()
                .resolve(&AnnouncedObject::Block { hash, height });

            let is_more_canonical = self
                .global_state_lock
                .lock(|s| s.incoming_block_is_more_canonical(&last))
                .await;
            if is_validated && is_more_canonical {
                self.to_main_tx
                    .send(PeerTaskToMain::CannotConnectToTipOf(self.peer_id))
                    .await?;
            }
            return Ok(None);
        }

        let mut blocks = std::mem::take(path);
        blocks.reverse();
        let Some(new_block_height) = self.pass_valid_blocks_to_main_loop(blocks).await? else {
            return Ok(None);
        };

        // Request the block that the peer announced in the meantime, if any.
        if peer_state.highest_shared_block_height > new_block_height {
            peer.send(PeerMessage::BlockRequestByHeight(
                peer_state.highest_shared_block_height,
            ))
            .await?;
        }

        Ok(Some(new_block_height))
    }

    /// Respond to a sync challenge issued by this peer.
    async fn handle_sync_challenge<S>(
        &mut self,
        sync_challenge: SyncChallenge,
        peer: &mut S,
    ) -> Result<bool>
    where
        S: Sink<PeerMessage> + TryStream<Ok = PeerMessage> + Unpin,
        <S as Sink<PeerMessage>>::Error: std::error::Error + Sync + Send + 'static,
        <S as TryStream>::Error: std::error::Error,
    {
        let response = {
            log_slow_scope!(fn_name!() + "::PeerMessage::SyncChallenge");

            info!("Got sync challenge from {}", self.peer_id);

            // Sync challenges are *always* punished to prevent a
            // malicious peer from spamming these, as they are expensive
            // to respond to.
            self.punish(NegativePeerSanction::ReceivedSyncChallenge)
                .await?;

            let response = self
                .global_state_lock
                .lock_guard()
                .await
                .response_to_sync_challenge(sync_challenge)
                .await;

            match response {
                Ok(resp) => resp,
                Err(e) => {
                    warn!("could not generate sync challenge response:\n{e}");
                    self.punish(NegativePeerSanction::InvalidSyncChallenge)
                        .await?;
                    return Ok(KEEP_CONNECTION_ALIVE);
                }
            }
        };

        debug!("Responding to sync challenge from {} ...", self.peer_id);
        peer.send(PeerMessage::SyncChallengeResponse(Box::new(response)))
            .await?;
        info!("Responded to sync challenge from {}", self.peer_id);

        Ok(KEEP_CONNECTION_ALIVE)
    }

    /// Handle a response to a sync challenge issued to this peer.
    async fn handle_sync_challenge_response(
        &mut self,
        challenge_response: Box<SyncChallengeResponse>,
        peer_state_info: &mut MutablePeerState,
    ) -> Result<bool> {
        const SYNC_RESPONSE_TIMEOUT: Timestamp = Timestamp::seconds(200);

        log_slow_scope!(fn_name!() + "::PeerMessage::SyncChallengeResponse");
        info!("Got sync challenge response from {}", self.peer_id);

        // The purpose of the sync challenge and sync challenge response
        // is to avoid going into sync mode based on a malicious target
        // fork. Instead of verifying that the claimed proof-of-work
        // number is correct (which would require sending and verifying,
        // at least, all blocks between luca (whatever that is) and the
        // claimed tip), we use a heuristic that requires less
        // communication and less verification work. The downside of
        // using a heuristic here is a nonzero false positive and false
        // negative rate. Note that the false negative event
        // (maliciously sending someone into sync mode based on a bogus
        // fork) still requires a significant amount of work from the
        // attacker, *in addition* to being lucky. Also, down the line
        // succinctness (and more specifically, recursive block
        // validation) obviates this entire subprotocol.

        // Did we issue a challenge?
        let Some(issued_challenge) = peer_state_info.sync_challenge else {
            warn!("Sync challenge response was not prompted.");
            self.punish(NegativePeerSanction::UnexpectedSyncChallengeResponse)
                .await?;
            return Ok(KEEP_CONNECTION_ALIVE);
        };

        // Decrement the display counter.
        let mut global_state_mut = self.global_state_lock.lock_guard_mut().await;
        let sync_anchor = global_state_mut.net.sync_anchor.clone();
        if let SyncStatus::Challenges(number) = global_state_mut.net.sync_status {
            global_state_mut.net.sync_status = SyncStatus::Challenges(number.saturating_sub(1));
        }
        drop(global_state_mut);

        // Reset the challenge, regardless of the response's success.
        peer_state_info.sync_challenge = None;

        // Does response match issued challenge?
        let network = self.global_state_lock.cli().network;
        if !challenge_response.matches(network, issued_challenge) {
            self.punish(NegativePeerSanction::InvalidSyncChallengeResponse)
                .await?;
            return Ok(KEEP_CONNECTION_ALIVE);
        }

        let Ok(challenge_response_tip_hash) =
            Block::try_from(challenge_response.tip.clone()).map(|block| block.hash())
        else {
            self.punish(NegativePeerSanction::InvalidSyncChallengeResponse)
                .await?;
            return Ok(KEEP_CONNECTION_ALIVE);
        };

        // Does response verify?
        let claimed_tip_height = challenge_response.tip.header.height;
        let now = self.now();
        if !challenge_response.is_valid(now, network).await {
            self.punish(NegativePeerSanction::InvalidSyncChallengeResponse)
                .await?;
            return Ok(KEEP_CONNECTION_ALIVE);
        }

        // If we are already syncing, then most likely another peer
        // activated the sync loop. That's great, now we can sync from
        // multiple peers simultaneously! At this point we know that we
        // are not at risk of being tricked into entering sync mode
        // maliciously. So we can proceed to inform the sync loop of the
        // extra available peer. (Otherwise we need to do more
        // scrutiny.)
        if sync_anchor.is_some() {
            self.to_main_tx
                .send(PeerTaskToMain::NewPeer(self.peer_id))
                .await?;
            info!("Informing sync loop of new available peer.");
            return Ok(KEEP_CONNECTION_ALIVE);
        }

        // Does cumulative proof-of-work evolve reasonably?
        let own_tip_header = *self
            .global_state_lock
            .lock_guard()
            .await
            .chain
            .tip()
            .header();
        if !challenge_response.check_pow(network, own_tip_header.height) {
            self.punish(NegativePeerSanction::FishyPowEvolutionChallengeResponse)
                .await?;
            return Ok(KEEP_CONNECTION_ALIVE);
        }

        // Is there some specific (*i.e.*, not aggregate) proof of work?
        if network.is_main() && !challenge_response.check_difficulty(own_tip_header.difficulty) {
            self.punish(NegativePeerSanction::FishyDifficultiesChallengeResponse)
                .await?;
            return Ok(KEEP_CONNECTION_ALIVE);
        }

        // Did it come in time?
        let time_delta = now - issued_challenge.issued_at;
        if time_delta > SYNC_RESPONSE_TIMEOUT {
            warn!(
                "Response from {} to sync challenge came in {} ms but timeout period is {}.",
                self.peer_id,
                time_delta.to_millis(),
                SYNC_RESPONSE_TIMEOUT.to_millis()
            );
            self.punish(NegativePeerSanction::TimedOutSyncChallengeResponse)
                .await?;
            return Ok(KEEP_CONNECTION_ALIVE);
        }

        info!("Successful sync challenge response; relaying peer tip info to main loop.");
        peer_state_info.successful_sync_challenge_response_time = Some(now);

        let mut sync_mmra_anchor = challenge_response.tip.body.block_mmr_accumulator;
        sync_mmra_anchor.append(issued_challenge.challenge.tip_digest);

        // Inform main loop
        self.to_main_tx
            .send(PeerTaskToMain::AddPeerMaxBlockHeight {
                peer_id: self.peer_id,
                peer_address: self.peer_address.clone(),
                claimed_height: claimed_tip_height,
                claimed_cumulative_pow: issued_challenge.accumulated_pow,
                claimed_block_mmra: sync_mmra_anchor,
                claimed_tip_header: Box::new(challenge_response.tip.header),
                claimed_block_digest: challenge_response_tip_hash,
            })
            .await?;

        Ok(KEEP_CONNECTION_ALIVE)
    }

    /// Handle peer messages and returns Ok(true) if connection should be closed.
    /// Connection should also be closed if an error is returned.
    /// Otherwise, returns OK(false).
    ///
    /// Locking:
    ///   * Acquires `global_state_lock` for read and write.
    async fn handle_peer_message<S>(
        &mut self,
        msg: PeerMessage,
        peer: &mut S,
        peer_state_info: &mut MutablePeerState,
    ) -> Result<bool>
    where
        S: Sink<PeerMessage> + TryStream<Ok = PeerMessage> + Unpin,
        <S as Sink<PeerMessage>>::Error: std::error::Error + Sync + Send + 'static,
        <S as TryStream>::Error: std::error::Error,
    {
        debug!("Received {} from peer {}", msg.get_type(), self.peer_id);
        match msg {
            PeerMessage::Bye => {
                // Note that the current peer is not removed from the connected peers here
                // but that this is done by the caller.
                info!("Got bye. Closing connection to peer");
                Ok(DISCONNECT_CONNECTION)
            }
            PeerMessage::PeerListRequest => {
                let peer_info = {
                    log_slow_scope!(fn_name!() + "::PeerMessage::PeerListRequest");

                    // We are interested in the address on which peers accept ingoing connections,
                    // not in the address in which they are connected to us. We are only interested in
                    // peers that accept incoming connections.
                    let mut peer_info: Vec<(SocketAddr, u128)> =
                        self.global_state_lock.peers().with_connected(|connected| {
                            connected
                                .values()
                                .filter(|peer_info| {
                                    peer_info.listen_address().is_some()
                                        && !peer_info.is_local_connection()
                                })
                                .take(MAX_PEER_LIST_LENGTH) // limit length of response
                                .filter_map(|peer_info| {
                                    multiaddr_to_socketaddr(
                                        &peer_info
                                            .listen_address()
                                            .expect("already filtered for some listen address"),
                                    )
                                    .map(|socket_addr| (socket_addr, peer_info.instance_id()))
                                })
                                .collect()
                        });

                    // We sort the returned list, so this function is easier to test
                    peer_info.sort_by_cached_key(|x| x.0);
                    peer_info
                };

                debug!("Responding with: {:?}", peer_info);
                peer.send(PeerMessage::PeerListResponse(peer_info)).await?;
                Ok(KEEP_CONNECTION_ALIVE)
            }
            PeerMessage::PeerListResponse(_) => {
                // Peer lists are never requested anymore; peers are discovered
                // through the DHT.
                debug!("Ignoring unsolicited peer list");
                Ok(KEEP_CONNECTION_ALIVE)
            }
            PeerMessage::TipWithParentAccumulatorRequest => {
                if !self.may_serve_blocks(1).await? {
                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                // Serving this response is intended to be very low cost. So
                // avoid reading from disk/archival state to fetch earlier
                // mutator set accumulators.
                let response = {
                    let state = self.global_state_lock.lock_guard().await;
                    let tip = state.chain.tip();
                    let parent_accumulator = state
                        .chain
                        .recent_mutator_sets()
                        .mutator_set(tip.body().transaction_kernel().mutator_set_hash);
                    match parent_accumulator {
                        Some(parent_accumulator) => Some(BlockWithParentAccumulator {
                            block: tip.try_into()?,
                            parent_accumulator: parent_accumulator.clone(),
                        }),
                        None => None,
                    }
                };
                match response {
                    Some(response) => {
                        peer.send(PeerMessage::TipWithParentAccumulator(Box::new(response)))
                            .await?;
                    }
                    None => {
                        debug!("Cannot serve tip with its parent's accumulator");
                    }
                }
                Ok(KEEP_CONNECTION_ALIVE)
            }
            PeerMessage::TipWithParentAccumulator(response) => {
                self.receive_tip(*response, peer_state_info).await?;
                Ok(KEEP_CONNECTION_ALIVE)
            }
            PeerMessage::ArchivalMutatorSetRequest(request) => {
                log_slow_scope!(fn_name!() + "::PeerMessage::ArchivalMutatorSetRequest");

                if self.global_state_lock.cli().no_serve_archival_mutator_set {
                    debug!("Not serving the archival mutator set");
                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                // A download starts at the tip; later frames read the
                // snapshot it took, which outlives the tip.
                let tip_hash = self.global_state_lock.lock_guard().await.chain.tip_hash();
                if request.offset == 0 && request.block_hash != tip_hash {
                    self.punish(NegativePeerSanction::UnwantedMessage).await?;
                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                let work = self.global_state_lock.cli().archival_mutator_set_work();
                let requester = self.peer_ams_party();
                let server = self.own_ams_part().await;
                if !request.meets(requester, server, ArchivalMutatorSetRequest::target(work)) {
                    self.punish(NegativePeerSanction::ArchivalMutatorSetRequest(1))
                        .await?;
                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                // Take a snapshot only when a download starts. A later frame
                // must come from the snapshot taken then.
                let state = self.global_state_lock.lock_guard().await;
                let archival_state = state.chain.archival_state();
                let snapshot = if request.offset == 0 {
                    info!("Serving archival mutator set. Taking snapshot.");
                    archival_state
                        .snapshot_mutator_set(request.block_hash)
                        .await?
                } else {
                    archival_state
                        .existing_mutator_set_snapshot(request.block_hash)
                        .await?
                };
                drop(state);
                let Some((path, total_len)) = snapshot else {
                    debug!(
                        "Not serving the archival mutator set as of {}: no snapshot",
                        request.block_hash
                    );
                    return Ok(KEEP_CONNECTION_ALIVE);
                };

                info!("Snapshot completed. Now serving.");

                // Punishment is relative to total size of the AMS.
                let frames = ArchivalMutatorSetRequest::num_frames(total_len);
                self.punish(NegativePeerSanction::ArchivalMutatorSetRequest(frames))
                    .await?;
                if request.offset >= total_len {
                    return Ok(KEEP_CONNECTION_ALIVE);
                }
                let len = std::cmp::min(
                    total_len - request.offset,
                    ARCHIVAL_MUTATOR_SET_FRAME_BYTES as u64,
                );
                let bytes =
                    ArchivalState::read_stream_frame(&path, request.offset, len as usize).await?;
                let frame = ArchivalMutatorSetFrame {
                    block_hash: request.block_hash,
                    total_len,
                    offset: request.offset,
                    bytes,
                };
                peer.send(PeerMessage::ArchivalMutatorSet(Box::new(frame)))
                    .await?;
                Ok(KEEP_CONNECTION_ALIVE)
            }
            PeerMessage::ArchivalMutatorSet(frame) => {
                log_slow_scope!(fn_name!() + "::PeerMessage::ArchivalMutatorSet");

                let Some(download) = peer_state_info.archival_mutator_set_download.clone() else {
                    debug!("Ignoring unsolicited archival mutator set frame");
                    self.punish(NegativePeerSanction::UnwantedMessage).await?;
                    return Ok(KEEP_CONNECTION_ALIVE);
                };
                if frame.block_hash != download.block_hash
                    || frame.offset != download.next_offset
                    || frame.bytes.is_empty()
                    || frame.bytes.len() > ARCHIVAL_MUTATOR_SET_FRAME_BYTES
                {
                    warn!("Ignoring archival mutator set frame that does not fit the download");
                    self.punish(NegativePeerSanction::UnwantedMessage).await?;
                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                if frame.total_len > archival_mutator_set_max_stream_len(&download.expected) {
                    warn!("Archival mutator set larger than the block allows");
                    peer_state_info.archival_mutator_set_download = None;
                    self.punish(NegativePeerSanction::InvalidArchivalMutatorSet)
                        .await?;
                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                let received = self
                    .global_state_lock
                    .lock_guard()
                    .await
                    .chain
                    .archival_state()
                    .receive_mutator_set_frame(frame.block_hash, frame.offset, &frame.bytes)
                    .await?;
                info!("Received share of archival mutator set");

                if received < frame.total_len {
                    let request = ArchivalMutatorSetRequest {
                        block_hash: download.block_hash,
                        nonce: download.nonce,
                        offset: received,
                    };
                    peer_state_info.archival_mutator_set_download =
                        Some(ArchivalMutatorSetDownload {
                            next_offset: received,
                            requested_at: self.now(),
                            ..download
                        });
                    peer.send(PeerMessage::ArchivalMutatorSetRequest(request))
                        .await?;
                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                info!("Received full archival mutator set. Now validating.");
                peer_state_info.archival_mutator_set_download = None;
                let data_dir = self
                    .global_state_lock
                    .lock(|state| state.chain.archival_state().data_dir().clone())
                    .await;
                let valid = ArchivalState::validate_received_mutator_set(
                    &data_dir,
                    frame.block_hash,
                    download.expected,
                )
                .await?;
                if !valid {
                    warn!("Archival mutator set received from peer does not validate");
                    self.punish(NegativePeerSanction::InvalidArchivalMutatorSet)
                        .await?;
                    return Ok(KEEP_CONNECTION_ALIVE);
                }
                info!(
                    "Archival mutator set as of block {} is valid",
                    frame.block_hash
                );
                self.to_main_tx
                    .send(PeerTaskToMain::ArchivalMutatorSet(frame.block_hash))
                    .await?;
                Ok(KEEP_CONNECTION_ALIVE)
            }
            PeerMessage::BlockNotificationRequest => {
                debug!("Got BlockNotificationRequest");

                let notification = {
                    let state = self.global_state_lock.lock_guard().await;
                    self.block_notification(state.chain.tip())
                };
                peer.send(notification).await?;

                Ok(KEEP_CONNECTION_ALIVE)
            }
            PeerMessage::BlockNotification(_) | PeerMessage::BlockNotificationWithPowWitness(_) => {
                const SYNC_CHALLENGE_COOLDOWN: Timestamp = Timestamp::minutes(10);

                let (block_notification, verified) = match msg {
                    PeerMessage::BlockNotification(block_notification) => {
                        if self.peer_handshake_data.version.announces_blocks_with_pow() {
                            warn!(
                                "Peer of version {} announced a block without its proof of work",
                                self.peer_handshake_data.version
                            );
                            self.punish(NegativePeerSanction::UnwantedMessage).await?;
                            return Ok(KEEP_CONNECTION_ALIVE);
                        }
                        (block_notification, false)
                    }
                    PeerMessage::BlockNotificationWithPowWitness(with_witness) => {
                        // The notification is verified against the parent if that
                        // is known. Otherwise, it is treated like a notification
                        // without witness.
                        let network = self.global_state_lock.cli().network;
                        let parent_digest = with_witness.header().prev_block_digest;
                        let parent = {
                            let state = self.global_state_lock.lock_guard().await;
                            let tip = state.chain.tip();
                            if tip.hash() == parent_digest {
                                Some(*tip.header())
                            } else if state.chain.is_archival_node() {
                                state
                                    .chain
                                    .archival_state()
                                    .get_block_header(parent_digest)
                                    .await
                            } else {
                                None
                            }
                        };
                        let verified = match parent {
                            Some(parent) => {
                                if let Err(error) =
                                    with_witness.validate_against_parent(&parent, network)
                                {
                                    warn!(
                                        "Block notification from {} is invalid: {error}",
                                        self.peer_id
                                    );
                                    self.punish(NegativePeerSanction::InvalidBlock((
                                        with_witness.header().height,
                                        with_witness.hash(),
                                    )))
                                    .await?;
                                    return Ok(KEEP_CONNECTION_ALIVE);
                                }
                                true
                            }
                            None => {
                                debug!(
                                    "Cannot verify block notification; parent {parent_digest} is unknown"
                                );
                                false
                            }
                        };
                        (PeerBlockNotification::from(with_witness.as_ref()), verified)
                    }
                    _ => unreachable!(),
                };
                self.give_up_refused_download(block_notification.hash, peer_state_info)
                    .await?;
                let (tip_header, sync_anchor_height) = {
                    let state = self.global_state_lock.lock_guard().await;
                    (
                        *state.chain.tip().header(),
                        state
                            .net
                            .sync_anchor
                            .as_ref()
                            .map(|sync_anchor| sync_anchor.champion.0.height),
                    )
                };
                debug!(
                    "Got BlockNotification of height {}. Own height is {}",
                    block_notification.height, tip_header.height
                );

                // If we are syncing and:
                if let Some(height) = sync_anchor_height {
                    // - and announced block succeeds sync anchor, then request it;
                    if height.next() == block_notification.height {
                        peer.send(PeerMessage::BlockRequestByHeight(block_notification.height))
                            .await?;
                    }
                    // - otherwise, ignore it.
                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                // Issue challenge if appropriate.
                let sync_mode_threshold = self.global_state_lock.cli().sync_mode_threshold;
                let now = self.now();
                let time_since_latest_successful_challenge = peer_state_info
                    .successful_sync_challenge_response_time
                    .map(|then| now - then);
                let cooldown_expired = time_since_latest_successful_challenge
                    .is_none_or(|time_passed| time_passed > SYNC_CHALLENGE_COOLDOWN);
                let claimed_height_and_pow_exceed_sync_mode_threshold =
                    GlobalState::sync_mode_threshold_stateless(
                        &tip_header,
                        block_notification.height,
                        block_notification.cumulative_proof_of_work,
                        sync_mode_threshold,
                    );
                let is_light_node = self.global_state_lock.cli().node_type == NodeType::Light;
                if claimed_height_and_pow_exceed_sync_mode_threshold && is_light_node {
                    info!("Announced block is too far ahead for a light node to connect to.");

                    // A peer that did not answer may be able to now that it has
                    // a new tip.
                    if peer_state_info.tip_requested {
                        self.request_tip_if_searching(peer, peer_state_info).await?;
                    }

                    self.request_tip_if_behind(&block_notification, peer, peer_state_info)
                        .await?;
                    return Ok(KEEP_CONNECTION_ALIVE);
                }
                if cooldown_expired && claimed_height_and_pow_exceed_sync_mode_threshold {
                    debug!("sync mode criterion satisfied.");

                    if peer_state_info.sync_challenge.is_some() {
                        warn!("Cannot launch new sync challenge because one is already on-going.");
                        return Ok(KEEP_CONNECTION_ALIVE);
                    }

                    info!(
                        "Peer indicates block which satisfies sync mode criterion, issuing challenge."
                    );
                    let challenge = SyncChallenge::generate(
                        &block_notification,
                        tip_header.height,
                        self.rng.random(),
                    );
                    peer_state_info.sync_challenge = Some(IssuedSyncChallenge::new(
                        challenge,
                        block_notification.cumulative_proof_of_work,
                        self.now(),
                    ));

                    debug!("sending challenge ...");
                    peer.send(PeerMessage::SyncChallenge(challenge)).await?;

                    // Update the display sync state to reflect the new number.
                    let mut global_state_mut = self.global_state_lock.lock_guard_mut().await;
                    if let SyncStatus::Challenges(number) = global_state_mut.net.sync_status {
                        global_state_mut.net.sync_status =
                            SyncStatus::Challenges(number.saturating_add(1));
                    } else {
                        global_state_mut.net.sync_status = SyncStatus::Challenges(1);
                    }
                    drop(global_state_mut);

                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                // If block is new, request it.
                peer_state_info.highest_shared_block_height = block_notification.height;
                let block_is_new = tip_header.cumulative_proof_of_work
                    < block_notification.cumulative_proof_of_work;

                debug!("block_is_new: {}", block_is_new);

                if block_is_new
                    && peer_state_info.fork_reconciliation_blocks.is_empty()
                    && sync_anchor_height.is_none()
                    && !claimed_height_and_pow_exceed_sync_mode_threshold
                {
                    let block = AnnouncedObject::Block {
                        hash: block_notification.hash,
                        height: block_notification.height,
                    };
                    let request_now = self
                        .global_state_lock
                        .pending_requests()
                        .record_announcement(
                            block,
                            Announcer {
                                verified,
                                ..self.announcer()
                            },
                            self.system_time(),
                        );
                    if !request_now {
                        debug!("block announcement recorded; not requesting it now");
                        return Ok(KEEP_CONNECTION_ALIVE);
                    }

                    debug!(
                        "sending BlockRequestByHeight to peer for block with height {}",
                        block_notification.height
                    );
                    peer.send(PeerMessage::BlockRequestByHeight(block_notification.height))
                        .await?;

                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                // If block is not new, maybe we are properly synced?
                let mut global_state_mut = self.global_state_lock.lock_guard_mut().await;
                if tip_header.height == block_notification.height
                    && SyncStatus::Unknown == global_state_mut.net.sync_status
                {
                    global_state_mut.net.sync_status = SyncStatus::Synced;
                }

                Ok(KEEP_CONNECTION_ALIVE)
            }
            PeerMessage::SyncChallenge(sync_challenge) => {
                self.handle_sync_challenge(sync_challenge, peer).await
            }
            PeerMessage::SyncChallengeResponse(challenge_response) => {
                self.handle_sync_challenge_response(challenge_response, peer_state_info)
                    .await
            }
            PeerMessage::BlockRequestByHash(block_digest) => {
                if !self.may_serve_blocks(1).await? {
                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                if self.global_state_lock.cli().node_type == NodeType::Light {
                    self.serve_tip_if(|tip| tip.hash() == block_digest, peer)
                        .await?;
                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                let block = self
                    .global_state_lock
                    .lock_guard()
                    .await
                    .chain
                    .archival_state()
                    .get_block(block_digest)
                    .await?;

                match block {
                    None => {
                        if self
                            .global_state_lock
                            .lock_guard()
                            .await
                            .net
                            .sync_anchor
                            .is_none()
                        {
                            self.punish(NegativePeerSanction::RequestForUnknownBlock)
                                .await?;
                        }
                        // TODO: Consider punishing here
                        warn!("Peer requested unknown block with hash {:x}", block_digest);
                        Ok(KEEP_CONNECTION_ALIVE)
                    }
                    Some(b) => {
                        if b.header().height.is_genesis() {
                            self.punish(NegativePeerSanction::RequestForGenesisBlock)
                                .await?;
                            return Ok(KEEP_CONNECTION_ALIVE);
                        }

                        peer.send(PeerMessage::Block(Box::new(b.try_into().unwrap())))
                            .await?;
                        Ok(KEEP_CONNECTION_ALIVE)
                    }
                }
            }
            PeerMessage::BlockRequestByHeight(block_height) => {
                log_slow_scope!(fn_name!() + "::PeerMessage::BlockRequestByHeight");

                if !self.may_serve_blocks(1).await? {
                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                debug!("Got BlockRequestByHeight of height {}", block_height);

                if block_height.is_genesis() {
                    self.punish(NegativePeerSanction::RequestForGenesisBlock)
                        .await?;
                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                if self.global_state_lock.cli().node_type == NodeType::Light {
                    self.serve_tip_if(|tip| tip.header().height == block_height, peer)
                        .await?;
                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                // If a block of that height lives in archival state, send that.
                let canonical_block_digest = self
                    .global_state_lock
                    .lock_guard()
                    .await
                    .chain
                    .archival_state()
                    .archival_block_mmr
                    .ammr()
                    .try_get_leaf(block_height.into())
                    .await;
                if let Some(block_digest) = canonical_block_digest {
                    let block = self
                        .global_state_lock
                        .lock_guard()
                        .await
                        .chain
                        .archival_state()
                        .get_block(block_digest)
                        .await?
                        .expect("block should live in archival state because fetching the block digest from height worked");

                    debug!("Sending block");
                    let transfer_block = TransferBlock::try_from(block)
                        .expect("block fetched from archival state should be valid");
                    peer.send(PeerMessage::Block(Box::new(transfer_block)))
                        .await?;
                    debug!("Sent block");
                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                // If we are not syncing, and this block height is unknown, then
                //  a) the peer is confused; or
                //  b) the peer is malicious; or
                //  c) the peer is syncing to a block height higher than our
                //     own. In this last case, the peer will incur punishments
                //     from us until they are synced. However, until they are
                //     synced there is no way for us to determine whether they
                //     are honest or malicious, so until then we treat the
                //     costly response (requiring a disk read) as expensive (in
                //     terms of standing).
                let sync_mode_active = self
                    .global_state_lock
                    .lock_guard()
                    .await
                    .net
                    .sync_anchor
                    .is_some();
                if !sync_mode_active {
                    let own_tip_height = self
                        .global_state_lock
                        .lock_guard()
                        .await
                        .chain
                        .tip()
                        .header()
                        .height;
                    warn!("Got block request by height ({block_height}) for unknown block. Own tip height is {own_tip_height}.");
                    self.punish(NegativePeerSanction::BlockRequestUnknownHeight)
                        .await?;

                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                // If we are syncing, the requested block might be managed by
                // the sync loop. So ask it. The various handlers downstream
                // this message will eventually send the peer a response.
                let _ = self
                    .to_main_tx
                    .send(PeerTaskToMain::PeerWantsSyncBlock(
                        self.peer_id,
                        block_height,
                        None,
                    ))
                    .await;

                Ok(KEEP_CONNECTION_ALIVE)
            }
            PeerMessage::Block(t_block) => {
                log_slow_scope!(fn_name!() + "::PeerMessage::Block");

                debug!(
                    "Got new block from peer {}, height {}, mined {}",
                    self.peer_id,
                    t_block.header.height,
                    t_block.header.timestamp.standard_format()
                );

                let block = match Block::try_from(*t_block) {
                    Ok(block) => Box::new(block),
                    Err(e) => {
                        warn!("Peer sent invalid block: {e:?}");
                        self.punish(NegativePeerSanction::InvalidTransferBlock)
                            .await?;

                        return Ok(KEEP_CONNECTION_ALIVE);
                    }
                };

                // If sync mode is active, incoming blocks are destined for the
                // sync loop.
                let champion = self
                    .global_state_lock
                    .lock_guard()
                    .await
                    .net
                    .sync_anchor
                    .as_ref()
                    .map(|sync_anchor| sync_anchor.champion);
                if let Some(champion) = champion {
                    let extends_champion = block.header().prev_block_digest == champion.1;
                    if !extends_champion {
                        warn!(
                            "Ignoring unauthenticated block {} / {:x} from peer {}: the peer \
                             can serve authenticated blocks, and the block does not extend \
                             the sync champion.",
                            block.header().height,
                            block.hash(),
                            self.peer_id
                        );
                        return Ok(KEEP_CONNECTION_ALIVE);
                    }

                    self.receive_sync_block(block, champion, None).await?;
                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                // Activate the shallow fork reconciliation mechanism if
                // necessary, otherwise immediately proceed to processing the
                // block.
                if let Some(new_block_height) =
                    self.try_ensure_path(block, peer, peer_state_info).await?
                {
                    // Update the tracker variable tracking the height of the
                    // highest block shared with us so far by this peer.
                    peer_state_info.highest_shared_block_height = new_block_height;
                }

                // Reward happens as part of `try_ensure_path`

                Ok(KEEP_CONNECTION_ALIVE)
            }
            PeerMessage::BlockRequestBatch(BlockRequestBatch {
                known_blocks,
                max_response_len,
                anchor,
            }) => {
                // Charged as a full batch; the count is fixed before the lock
                // is taken.
                if !self
                    .may_serve_blocks(STANDARD_BLOCK_BATCH_SIZE as u32)
                    .await?
                {
                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                debug!(
                    "Received BlockRequestBatch from peer {}, max_response_len: {max_response_len}",
                    self.peer_id
                );

                if known_blocks.len() > MAX_NUM_DIGESTS_IN_BATCH_REQUEST {
                    self.punish(NegativePeerSanction::BatchBlocksRequestTooManyDigests)
                        .await?;

                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                // The last block in the list of the peer's known block is the
                // earliest block, block with lowest height, the peer has
                // requested. If it does not belong to canonical chain, none of
                // the later will. So we can do an early abort in that case.
                let least_preferred = match known_blocks.last() {
                    Some(least_preferred) => *least_preferred,
                    None => {
                        self.punish(NegativePeerSanction::BatchBlocksRequestEmpty)
                            .await?;

                        return Ok(KEEP_CONNECTION_ALIVE);
                    }
                };

                let state = self.global_state_lock.lock_guard().await;
                let block_mmr_num_leafs = state.chain.tip().header().height.next().into();
                let luca_is_known = state
                    .chain
                    .archival_state()
                    .block_belongs_to_canonical_chain(least_preferred)
                    .await;
                if !luca_is_known || anchor.num_leafs() > block_mmr_num_leafs {
                    drop(state);
                    self.punish(NegativePeerSanction::BatchBlocksUnknownRequest)
                        .await?;
                    peer.send(PeerMessage::UnableToSatisfyBatchRequest).await?;

                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                // Happy case: At least *one* of the blocks referenced by peer
                // is known to us.
                let first_block_in_response = {
                    let mut first_block_in_response: Option<BlockHeight> = None;
                    for block_digest in known_blocks {
                        if state
                            .chain
                            .archival_state()
                            .block_belongs_to_canonical_chain(block_digest)
                            .await
                        {
                            let height = state
                                .chain
                                .archival_state()
                                .get_block_header(block_digest)
                                .await
                                .unwrap()
                                .height;
                            first_block_in_response = Some(height);
                            debug!(
                                "Found block in canonical chain for batch response: {}",
                                block_digest
                            );
                            break;
                        }
                    }

                    first_block_in_response
                        .expect("existence of LUCA should have been established already.")
                };

                debug!(
                    "Peer's most preferred block has height {first_block_in_response}.\
                 Now building response from that height."
                );

                // Get the relevant blocks, at most batch-size many, descending from the
                // peer's (alleged) most canonical block. Don't exceed `max_response_len`
                // or `STANDARD_BLOCK_BATCH_SIZE` number of blocks in response.
                let max_response_len = cmp::min(
                    max_response_len,
                    self.global_state_lock.cli().sync_mode_threshold,
                );
                let max_response_len = cmp::max(max_response_len, MINIMUM_BLOCK_BATCH_SIZE);
                let max_response_len = cmp::min(max_response_len, STANDARD_BLOCK_BATCH_SIZE);

                let mut digests_of_returned_blocks = Vec::with_capacity(max_response_len);
                let response_start_height: u64 = first_block_in_response.into();
                let mut i: u64 = 1;
                while digests_of_returned_blocks.len() < max_response_len {
                    let block_height = response_start_height + i;
                    match state
                        .chain
                        .archival_state()
                        .archival_block_mmr
                        .ammr()
                        .try_get_leaf(block_height)
                        .await
                    {
                        Some(digest) => {
                            digests_of_returned_blocks.push(digest);
                        }
                        None => break,
                    }
                    i += 1;
                }

                let mut returned_blocks: Vec<Block> =
                    Vec::with_capacity(digests_of_returned_blocks.len());
                for block_digest in digests_of_returned_blocks {
                    let block = state
                        .chain
                        .archival_state()
                        .get_block(block_digest)
                        .await?
                        .unwrap();
                    returned_blocks.push(block);
                }

                let authenticated_response =
                    Self::anchor_authenticated_block_response(&state, returned_blocks, &anchor)
                        .await;

                // issue 457. do not hold lock across a peer.send(), nor self.punish()
                drop(state);

                let Some(response) = authenticated_response else {
                    warn!("Unable to satisfy batch-block request");
                    self.punish(NegativePeerSanction::BatchBlocksUnknownRequest)
                        .await?;
                    return Ok(KEEP_CONNECTION_ALIVE);
                };

                debug!("Returning {} blocks in batch response", response.len());

                let response = PeerMessage::BlockResponseBatch(response);
                peer.send(response).await?;

                Ok(KEEP_CONNECTION_ALIVE)
            }
            PeerMessage::BlockResponseBatch(authenticated_blocks) => {
                log_slow_scope!(fn_name!() + "::PeerMessage::BlockResponseBatch");

                debug!(
                    "handling block response batch with {} blocks",
                    authenticated_blocks.len()
                );

                // Guards the indexing of the first block, below.
                if authenticated_blocks.len() < MINIMUM_BLOCK_BATCH_SIZE {
                    warn!("Got smaller batch response than allowed");
                    self.punish(NegativePeerSanction::TooShortBlockBatch)
                        .await?;
                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                if self.global_state_lock.cli().node_type == NodeType::Light {
                    self.receive_catch_up_blocks(authenticated_blocks).await?;
                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                // Verify that we are in fact in syncing mode
                // TODO: Separate peer messages into those allowed under syncing
                // and those that are not
                let Some(sync_anchor) = self
                    .global_state_lock
                    .lock_guard()
                    .await
                    .net
                    .sync_anchor
                    .clone()
                else {
                    warn!("Received a batch of blocks without being in syncing mode");
                    self.punish(NegativePeerSanction::ReceivedBatchBlocksOutsideOfSync)
                        .await?;
                    return Ok(KEEP_CONNECTION_ALIVE);
                };

                // Verify that the response matches the current state
                // We get the latest block from the DB here since this message is
                // only valid for archival nodes.
                let (first_block, _) = &authenticated_blocks[0];
                let first_blocks_parent_digest: Digest = first_block.header.prev_block_digest;
                let most_canonical_own_block_match: Option<Block> = self
                    .global_state_lock
                    .lock_guard()
                    .await
                    .chain
                    .archival_state()
                    .get_block(first_blocks_parent_digest)
                    .await
                    .expect("Block lookup must succeed");
                let most_canonical_own_block_match: Block = match most_canonical_own_block_match {
                    Some(block) => block,
                    None => {
                        warn!("Got batch response with invalid start block");
                        self.punish(NegativePeerSanction::BatchBlocksInvalidStartHeight)
                            .await?;
                        return Ok(KEEP_CONNECTION_ALIVE);
                    }
                };

                // Convert all blocks to Block objects
                debug!(
                    "Found own block of height {} to match received batch",
                    most_canonical_own_block_match.kernel.header.height
                );
                let mut received_blocks = vec![];
                for (t_block, membership_proof) in authenticated_blocks {
                    let Ok(block) = Block::try_from(t_block) else {
                        warn!("Received invalid transfer block from peer");
                        self.punish(NegativePeerSanction::InvalidTransferBlock)
                            .await?;
                        return Ok(KEEP_CONNECTION_ALIVE);
                    };

                    if !membership_proof.verify(
                        block.header().height.into(),
                        block.hash(),
                        &sync_anchor.block_mmr.peaks(),
                        sync_anchor.block_mmr.num_leafs(),
                    ) {
                        warn!("Authentication of received block fails relative to anchor");
                        self.punish(NegativePeerSanction::InvalidBlockMmrAuthentication)
                            .await?;
                        return Ok(KEEP_CONNECTION_ALIVE);
                    }

                    received_blocks.push(block);
                }

                // Get the latest block that we know of and handle all received blocks
                self.handle_blocks(received_blocks, most_canonical_own_block_match)
                    .await?;

                // Reward happens as part of `handle_blocks`.

                Ok(KEEP_CONNECTION_ALIVE)
            }
            PeerMessage::ValidatedBlockRequestByHeight(request) => {
                log_slow_scope!(fn_name!() + "::PeerMessage::ValidatedBlockRequestByHeight");

                if !self.may_serve_blocks(1).await? {
                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                let ValidatedBlockRequestByHeight {
                    height: block_height,
                    anchor,
                } = request;
                debug!("Got ValidatedBlockRequestByHeight of height {block_height}");

                if block_height.is_genesis() {
                    self.punish(NegativePeerSanction::RequestForGenesisBlock)
                        .await?;
                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                let state = self.global_state_lock.lock_guard().await;
                let canonical_block_digest = state
                    .chain
                    .archival_state()
                    .archival_block_mmr
                    .ammr()
                    .try_get_leaf(block_height.into())
                    .await;
                let Some(block_digest) = canonical_block_digest else {
                    let sync_mode_active = state.net.sync_anchor.is_some();
                    drop(state);

                    // If this node is itself syncing, the requested block
                    // might be managed by the sync loop. The requester's
                    // anchor travels along, so that the sync loop can serve
                    // the block with its stored authentication path where
                    // that path suits the anchor, and decline otherwise.
                    if sync_mode_active {
                        let _ = self
                            .to_main_tx
                            .send(PeerTaskToMain::PeerWantsSyncBlock(
                                self.peer_id,
                                block_height,
                                Some(anchor),
                            ))
                            .await;

                        return Ok(KEEP_CONNECTION_ALIVE);
                    }

                    warn!(
                        "Got validated block request by height ({block_height}) for unknown block."
                    );
                    self.punish(NegativePeerSanction::BlockRequestUnknownHeight)
                        .await?;

                    return Ok(KEEP_CONNECTION_ALIVE);
                };

                let block = state
                    .chain
                    .archival_state()
                    .get_block(block_digest)
                    .await?
                    .expect("block should live in archival state because fetching the block digest from height worked");

                let authenticated_response =
                    Self::anchor_authenticated_block_response(&state, vec![block.clone()], &anchor)
                        .await;

                // issue 457. do not hold lock across a peer.send(), nor self.punish()
                drop(state);

                match authenticated_response {
                    Some(mut response) => {
                        let authenticated_block =
                            response.pop().expect("response has exactly one block");
                        peer.send(PeerMessage::ValidatedBlock(Box::new(authenticated_block)))
                            .await?;
                        debug!("Sent validated block of height {block_height}");
                    }
                    None => {
                        // No authentication path relative to the requester's
                        // anchor can be produced, so decline. How to proceed
                        // is the caller's decision.
                        peer.send(PeerMessage::UnableToSatisfyBatchRequest).await?;
                        debug!("Declined validated block request of height {block_height}");
                    }
                }

                Ok(KEEP_CONNECTION_ALIVE)
            }
            PeerMessage::ValidatedBlock(authenticated_block) => {
                log_slow_scope!(fn_name!() + "::PeerMessage::ValidatedBlock");

                let (t_block, membership_proof) = *authenticated_block;

                debug!(
                    "Got validated block from peer {}, height {}",
                    self.peer_id, t_block.header.height,
                );

                // Verify that we are in fact in syncing mode. The
                // authentication path is relative to the sync anchor, so the
                // message is meaningless outside of sync mode.
                let Some(sync_anchor) = self
                    .global_state_lock
                    .lock_guard()
                    .await
                    .net
                    .sync_anchor
                    .clone()
                else {
                    warn!("Received a validated block without being in syncing mode");
                    self.punish(NegativePeerSanction::ReceivedBatchBlocksOutsideOfSync)
                        .await?;
                    return Ok(KEEP_CONNECTION_ALIVE);
                };

                let Ok(block) = Block::try_from(t_block) else {
                    warn!("Received invalid transfer block from peer");
                    self.punish(NegativePeerSanction::InvalidTransferBlock)
                        .await?;
                    return Ok(KEEP_CONNECTION_ALIVE);
                };

                // The authentication path establishes, without access to the
                // block's parent, that the block is an ancestor of the tip
                // that is being synced towards.
                if !membership_proof.verify(
                    block.header().height.into(),
                    block.hash(),
                    &sync_anchor.block_mmr.peaks(),
                    sync_anchor.block_mmr.num_leafs(),
                ) {
                    warn!("Authentication of received block fails relative to anchor");
                    self.punish(NegativePeerSanction::InvalidBlockMmrAuthentication)
                        .await?;
                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                // The authentication path ties the block to the chain being
                // synced, but says nothing about the block's intrinsic
                // validity; `receive_sync_block` solo-validates.
                self.receive_sync_block(
                    Box::new(block),
                    sync_anchor.champion,
                    Some(membership_proof),
                )
                .await?;

                Ok(KEEP_CONNECTION_ALIVE)
            }
            PeerMessage::UnableToSatisfyBatchRequest => {
                log_slow_scope!(fn_name!() + "::PeerMessage::UnableToSatisfyBatchRequest");
                warn!(
                    "Peer {} reports inability to satisfy batch request.",
                    self.peer_id
                );
                if self.anchor_for_catching_up().await.is_some() {
                    self.to_main_tx
                        .send(PeerTaskToMain::CannotConnectToTipOf(self.peer_id))
                        .await?;
                }

                Ok(KEEP_CONNECTION_ALIVE)
            }
            PeerMessage::Handshake { .. } => {
                log_slow_scope!(fn_name!() + "::PeerMessage::Handshake");

                // The handshake should have been sent during connection
                // initialization. Here it is out of order at best, malicious at
                // worst.
                self.punish(NegativePeerSanction::InvalidMessage).await?;
                Ok(KEEP_CONNECTION_ALIVE)
            }
            PeerMessage::ConnectionStatus(TransferConnectionStatus::Refused(reason)) => {
                log_slow_scope!(fn_name!() + "::PeerMessage::ConnectionStatus");

                Err(PeerRefused(reason).into())
            }
            PeerMessage::ConnectionStatus(TransferConnectionStatus::Accepted) => {
                log_slow_scope!(fn_name!() + "::PeerMessage::ConnectionStatus");

                // The connection status should have been sent during connection
                // initialization. Here it is out of order at best, malicious at
                // worst.

                self.punish(NegativePeerSanction::InvalidMessage).await?;
                Ok(KEEP_CONNECTION_ALIVE)
            }
            PeerMessage::Transaction(transaction) => {
                log_slow_scope!(fn_name!() + "::PeerMessage::Transaction");

                if let Some(disconnect) = self.refuses_transactions().await? {
                    return Ok(disconnect);
                }

                // Early check for oversized announcements to prevent DoS
                for announcement in &transaction.kernel.announcements {
                    if announcement.message.len() > MAX_ANNOUNCEMENT_MESSAGE_SIZE {
                        warn!(
                            "Received transaction with oversized announcement: {} BFEs (max: {})",
                            announcement.message.len(),
                            MAX_ANNOUNCEMENT_MESSAGE_SIZE
                        );
                        self.punish(NegativePeerSanction::OversizedAnnouncement)
                            .await?;
                        return Ok(KEEP_CONNECTION_ALIVE);
                    }
                }

                let announced = AnnouncedObject::Transaction {
                    txid: transaction.kernel.txid(),
                    proof_quality: transaction.proof.proof_quality(),
                    mutator_set_hash: transaction.kernel.mutator_set_hash,
                };

                let num_inputs: u64 = transaction.kernel.inputs.len().try_into().unwrap();
                debug!(
                    "`peer_loop` received following transaction from peer. {num_inputs} inputs,\
                     {} outputs. Synced to mutator set hash: {}",
                    transaction.kernel.outputs.len(),
                    transaction.kernel.mutator_set_hash
                );

                if !self.global_state_lock.cli().relay_transaction(
                    num_inputs,
                    transaction.kernel.fee,
                    transaction.proof.proof_quality(),
                ) {
                    warn!("Received transaction not meeting relay criteria");
                    self.punish(NegativePeerSanction::UnrelayableTransaction)
                        .await?;
                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                let transaction: Transaction = (*transaction).into();

                let (tip, recent_mutator_sets, current_block_height) = {
                    let state = self.global_state_lock.lock_guard().await;

                    (
                        state.chain.tip_hash(),
                        state.chain.recent_mutator_sets().clone(),
                        state.chain.tip_height(),
                    )
                };

                let network = self.global_state_lock.cli().network;
                let consensus_rule_set =
                    ConsensusRuleSet::infer_from(network, current_block_height);

                // Which transactions are admitted to the mempool is policy
                let already_known = !self
                    .global_state_lock
                    .lock_guard()
                    .await
                    .mempool()
                    .accept_transaction(
                        transaction.kernel.txid(),
                        transaction.proof.proof_quality()?,
                        transaction.kernel.mutator_set_hash,
                    );
                let lustration_status = if current_block_height
                    > ConsensusRuleSet::first_lustration_block(network)
                {
                    Some(
                        self.global_state_lock
                            .lock_guard()
                            .await
                            .chain
                            .tip()
                            .header()
                            .pow
                            .lustration_status()
                            .expect("Lustration status of tip must be parseable after hardfork"),
                    )
                } else {
                    None
                };

                let admission = tx_admission::admissible(
                    (&transaction).into(),
                    &recent_mutator_sets,
                    lustration_status,
                    already_known,
                    self.now(),
                    network,
                    consensus_rule_set,
                )
                .await;

                // Only the proof can differ between peers' copies of the
                // announced transaction, so unless the proof is what failed,
                // no other announcer needs to be asked. The alternative is to
                // keep requesting transactions that will be rejected.
                if !matches!(admission, Err(TxAdmissionError::Invalid)) {
                    self.global_state_lock
                        .pending_requests()
                        .resolve(&announced);
                }

                if let Err(rejection) = admission {
                    let sanction = Self::sanction_for_inadmissible(
                        &transaction.kernel,
                        &recent_mutator_sets,
                        rejection,
                    );
                    if let Some(sanction) = sanction {
                        self.punish(sanction).await?;
                    }

                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                // Otherwise, relay to main
                let pt2m_transaction = PeerTaskToMainTransaction {
                    transaction,
                    confirmable_for_block: tip,
                };
                self.to_main_tx
                    .send(PeerTaskToMain::Transaction(Box::new(pt2m_transaction)))
                    .await?;

                Ok(KEEP_CONNECTION_ALIVE)
            }
            PeerMessage::TransactionNotification(tx_notification) => {
                // addresses #457
                // new scope for state read-lock to avoid holding across peer.send()
                {
                    log_slow_scope!(fn_name!() + "::PeerMessage::TransactionNotification");

                    if let Some(disconnect) = self.refuses_transactions().await? {
                        return Ok(disconnect);
                    }

                    // 0. Check that transaction meets relay criteria
                    if !self.global_state_lock.cli().relay_transaction(
                        tx_notification.num_inputs,
                        tx_notification.fee,
                        tx_notification.proof_quality,
                    ) {
                        debug!("transaction does not meet relay criteria");
                        return Ok(KEEP_CONNECTION_ALIVE);
                    }

                    // 1. Ignore if we already know this transaction, and
                    // the proof quality is not higher than what we already know.
                    let state = self.global_state_lock.lock_guard().await;
                    let accept_tx = state.mempool().accept_transaction(
                        tx_notification.txid,
                        tx_notification.proof_quality,
                        tx_notification.mutator_set_hash,
                    );
                    if !accept_tx {
                        debug!("transaction with same or higher proof quality was already known");
                        return Ok(KEEP_CONNECTION_ALIVE);
                    }

                    // The mempool holds transactions built against a recent
                    // ancestor, and proof upgraders update them.
                    if !state
                        .chain
                        .recent_mutator_sets()
                        .is_recent_enough_for_tx(tx_notification.mutator_set_hash)
                    {
                        debug!(
                            "transaction refers to a mutator set that is neither the tip's \
                             nor a recent ancestor's"
                        );
                        return Ok(KEEP_CONNECTION_ALIVE);
                    }
                }

                // 2. Request the actual `Transaction` from peer, unless another
                // peer task is already fetching it.
                let transaction = AnnouncedObject::Transaction {
                    txid: tx_notification.txid,
                    proof_quality: tx_notification.proof_quality,
                    mutator_set_hash: tx_notification.mutator_set_hash,
                };
                let request_now = self
                    .global_state_lock
                    .pending_requests()
                    .record_announcement(transaction, self.announcer(), self.system_time());
                if !request_now {
                    debug!("transaction announcement recorded; not requesting it now");
                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                debug!("requesting transaction from peer");
                peer.send(PeerMessage::TransactionRequest(tx_notification.txid))
                    .await?;

                Ok(KEEP_CONNECTION_ALIVE)
            }
            PeerMessage::TransactionRequest(transaction_identifier) => {
                let state = self.global_state_lock.lock_guard().await;
                let Some(transaction) = state.mempool().get(transaction_identifier) else {
                    return Ok(KEEP_CONNECTION_ALIVE);
                };

                let Ok(transfer_transaction) = transaction.try_into() else {
                    warn!("Peer requested transaction that cannot be converted to transfer object");
                    return Ok(KEEP_CONNECTION_ALIVE);
                };

                // Drop state immediately to prevent holding over a response.
                drop(state);

                peer.send(PeerMessage::Transaction(Box::new(transfer_transaction)))
                    .await?;

                Ok(KEEP_CONNECTION_ALIVE)
            }
            PeerMessage::LinkTx(transfer_link_tx) => {
                log_slow_scope!(fn_name!() + "::PeerMessage::LinkTx");

                if let Some(disconnect) = self.refuses_transactions().await? {
                    return Ok(disconnect);
                }

                // Early check for oversized announcements to prevent DoS
                for announcement in &transfer_link_tx.kernel.kernel.announcements {
                    if announcement.message.len() > MAX_ANNOUNCEMENT_MESSAGE_SIZE {
                        warn!(
                            "Received link transaction with oversized announcement: {} BFEs \
                             (max: {})",
                            announcement.message.len(),
                            MAX_ANNOUNCEMENT_MESSAGE_SIZE
                        );
                        self.punish(NegativePeerSanction::OversizedAnnouncement)
                            .await?;
                        return Ok(KEEP_CONNECTION_ALIVE);
                    }
                }

                let announced = AnnouncedObject::LinkTransaction {
                    txid: transfer_link_tx.kernel.kernel.txid(),
                    mutator_set_hash: transfer_link_tx.kernel.kernel.mutator_set_hash,
                };

                let num_inputs: u64 = transfer_link_tx.kernel.kernel.inputs.len() as u64;
                if !self
                    .global_state_lock
                    .cli()
                    .relay_link_transaction(num_inputs, transfer_link_tx.kernel.kernel.fee)
                {
                    warn!("Received link transaction not meeting relay criteria");
                    self.punish(NegativePeerSanction::UnrelayableTransaction)
                        .await?;
                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                let link_tx: LinkTx = (*transfer_link_tx).into();

                let (tip, recent_mutator_sets, current_block_height) = {
                    let state = self.global_state_lock.lock_guard().await;

                    (
                        state.chain.tip_hash(),
                        state.chain.recent_mutator_sets().clone(),
                        state.chain.tip_height(),
                    )
                };
                let network = self.global_state_lock.cli().network;
                let consensus_rule_set =
                    ConsensusRuleSet::infer_from(network, current_block_height);

                let (already_known, thruputs_known) = {
                    let state = self.global_state_lock.lock_guard().await;
                    (
                        !state.mempool().accept_link_transaction(
                            link_tx.txid(),
                            link_tx.kernel.kernel.mutator_set_hash,
                        ),
                        state.mempool().contains_outputs(&link_tx.kernel.thruputs),
                    )
                };

                // Every thruput must be an output of a mempool tx; the
                // mempool would refuse the link anyway, so its proof is not
                // worth verifying. Not punished since peer might be acting in
                // good faith: this node may simply not hold the predecessor.
                if !thruputs_known {
                    debug!("Received link transaction with unknown thruputs");
                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                let lustration_status = if current_block_height
                    > ConsensusRuleSet::first_lustration_block(network)
                {
                    Some(
                        self.global_state_lock
                            .lock_guard()
                            .await
                            .chain
                            .tip()
                            .header()
                            .pow
                            .lustration_status()
                            .expect("Lustration status of tip must be parseable after hardfork"),
                    )
                } else {
                    None
                };

                let admission = tx_admission::admissible(
                    (&link_tx).into(),
                    &recent_mutator_sets,
                    lustration_status,
                    already_known,
                    self.now(),
                    network,
                    consensus_rule_set,
                )
                .await;

                // Only the proof can differ between peers' copies of the
                // announced link transaction, so unless the proof is what
                // failed, no other announcer needs to be asked. the alternative
                // is to keep requesting objects that will be rejected.
                if !matches!(admission, Err(TxAdmissionError::Invalid)) {
                    self.global_state_lock
                        .pending_requests()
                        .resolve(&announced);
                }

                if let Err(rejection) = admission {
                    let sanction = Self::sanction_for_inadmissible(
                        &link_tx.kernel.kernel,
                        &recent_mutator_sets,
                        rejection,
                    );

                    if let Some(sanction) = sanction {
                        self.punish(sanction).await?;
                    }

                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                // Otherwise, relay to main
                let pt2m_link_tx = PeerTaskToMainLinkTx {
                    link_tx,
                    confirmable_for_block: tip,
                };
                self.to_main_tx
                    .send(PeerTaskToMain::LinkTx(Box::new(pt2m_link_tx)))
                    .await?;

                Ok(KEEP_CONNECTION_ALIVE)
            }
            PeerMessage::LinkTxNotification(link_tx_notification) => {
                {
                    log_slow_scope!(fn_name!() + "::PeerMessage::LinkTxNotification");

                    if let Some(disconnect) = self.refuses_transactions().await? {
                        return Ok(disconnect);
                    }

                    // No negative fees anywhere in the chain pipeline.
                    if link_tx_notification.fee.is_negative() {
                        debug!("link transaction notification carries a negative fee");
                        return Ok(KEEP_CONNECTION_ALIVE);
                    }

                    let state = self.global_state_lock.lock_guard().await;
                    if !state.mempool().accept_link_transaction(
                        link_tx_notification.txid,
                        link_tx_notification.mutator_set_hash,
                    ) {
                        debug!("link transaction was already known");
                        return Ok(KEEP_CONNECTION_ALIVE);
                    }

                    // Only accept link transactions synced to the tip.
                    if state.chain.tip_mutator_set_after().hash()
                        != link_tx_notification.mutator_set_hash
                    {
                        debug!("link transaction refers to non-canonical mutator set state");
                        return Ok(KEEP_CONNECTION_ALIVE);
                    }
                }

                // Request the actual `LinkTx` from peer, unless another peer
                // task is already fetching it.
                let link_transaction = AnnouncedObject::LinkTransaction {
                    txid: link_tx_notification.txid,
                    mutator_set_hash: link_tx_notification.mutator_set_hash,
                };
                let request_now = self
                    .global_state_lock
                    .pending_requests()
                    .record_announcement(link_transaction, self.announcer(), self.system_time());
                if !request_now {
                    debug!("link transaction announcement recorded; not requesting it now");
                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                debug!("requesting link transaction from peer");
                peer.send(PeerMessage::LinkTxRequest(link_tx_notification.txid))
                    .await?;

                Ok(KEEP_CONNECTION_ALIVE)
            }
            PeerMessage::LinkTxRequest(link_tx_identifier) => {
                let state = self.global_state_lock.lock_guard().await;
                let Some(link_tx) = state.mempool().get_link(link_tx_identifier) else {
                    return Ok(KEEP_CONNECTION_ALIVE);
                };

                let Ok(transfer_link_tx) = TransferLinkTx::try_from(link_tx) else {
                    warn!(
                        "Peer requested link transaction that cannot be converted to \
                         transfer object"
                    );
                    return Ok(KEEP_CONNECTION_ALIVE);
                };

                // Drop state immediately to prevent holding over a response.
                drop(state);

                peer.send(PeerMessage::LinkTx(Box::new(transfer_link_tx)))
                    .await?;

                Ok(KEEP_CONNECTION_ALIVE)
            }
            PeerMessage::BlockProposalNotification(block_proposal_notification) => {
                let verdict = match self
                    .global_state_lock
                    .cli()
                    .accept_block_proposal_from(&self.peer_address)
                {
                    // Avoid acquiring lock if ip validation failed
                    Err(reject_reason) => Err(reject_reason),
                    Ok(()) => self
                        .global_state_lock
                        .lock_guard()
                        .await
                        .favor_incoming_block_proposal_legacy(
                            block_proposal_notification.height,
                            block_proposal_notification.guesser_fee,
                        ),
                };

                match verdict {
                    Ok(_) => {
                        let proposal = AnnouncedObject::BlockProposal(
                            block_proposal_notification.body_mast_hash,
                        );
                        let request_now = self
                            .global_state_lock
                            .pending_requests()
                            .record_announcement(proposal, self.announcer(), self.system_time());
                        if !request_now {
                            debug!("block proposal announcement recorded; not requesting it now");
                            return Ok(KEEP_CONNECTION_ALIVE);
                        }

                        peer.send(PeerMessage::BlockProposalRequest(
                            BlockProposalRequest::new(block_proposal_notification.body_mast_hash),
                        ))
                        .await?
                    }
                    Err(reject_reason) => {
                        debug!(
                        "Rejecting notification of block proposal with guesser fee {} from peer \
                        {}. Reason:\n{reject_reason}",
                        block_proposal_notification.guesser_fee.display_n_decimals(5),
                        self.peer_id
                    )
                    }
                }

                Ok(KEEP_CONNECTION_ALIVE)
            }
            PeerMessage::BlockProposalNotificationRequest => {
                if self.global_state_lock.cli().secret_compositions {
                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                log_slow_scope!(fn_name!() + "::PeerMessage::BlockProposalNotificationRequest");

                let notification = self
                    .global_state_lock
                    .lock_guard()
                    .await
                    .mining_state
                    .block_proposal
                    .map(|proposal| BlockProposalNotification::from(proposal));
                if let Some(notification) = notification {
                    peer.send(PeerMessage::BlockProposalNotification(notification))
                        .await?;
                }

                Ok(KEEP_CONNECTION_ALIVE)
            }
            PeerMessage::BlockProposalRequest(block_proposal_request) => {
                if !self.may_serve_blocks(1).await? {
                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                let matching_proposal = self
                    .global_state_lock
                    .lock_guard()
                    .await
                    .mining_state
                    .block_proposal
                    .filter(|x| x.body().mast_hash() == block_proposal_request.body_mast_hash)
                    .map(|x| x.to_owned());
                if let Some(proposal) = matching_proposal {
                    peer.send(PeerMessage::BlockProposal(Box::new(proposal)))
                        .await?;
                } else {
                    self.punish(NegativePeerSanction::BlockProposalNotFound)
                        .await?;
                }

                Ok(KEEP_CONNECTION_ALIVE)
            }
            PeerMessage::BlockProposal(new_proposal) => {
                debug!("Got block proposal from peer.");

                let verdict = self
                    .global_state_lock
                    .cli()
                    .accept_block_proposal_from(&self.peer_address);

                // Avoid taking any locks if we don't accept block proposals
                // from this IP
                if verdict.is_err() {
                    self.punish(NegativePeerSanction::BlockProposalFromBlockedPeer)
                        .await?;
                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                // Answered once the delivery is a usable copy of what was
                // announced.
                let announced = AnnouncedObject::BlockProposal(new_proposal.body().mast_hash());

                if new_proposal
                    .body()
                    .transaction_kernel
                    .retires_before(self.now())
                {
                    debug!("Ignoring block proposal whose transaction has retired");
                    self.global_state_lock
                        .pending_requests()
                        .resolve(&announced);
                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                let Ok(guesser_reward) = new_proposal.body().total_guesser_reward() else {
                    self.punish(NegativePeerSanction::InvalidBlockProposal)
                        .await?;
                    return Ok(KEEP_CONNECTION_ALIVE);
                };

                // Is block proposal favorable? Decided before validity, so a
                // proposal that would be discarded anyway costs no proof
                // verification.
                let (is_favorable, tip) = {
                    let state = self.global_state_lock.lock_guard().await;
                    let is_favorable = state.favor_incoming_block_proposal(
                        new_proposal.header().prev_block_digest,
                        guesser_reward,
                    );
                    (is_favorable, state.chain.tip().to_owned())
                };

                if let Err(rejection_reason) = is_favorable {
                    if !matches!(
                        rejection_reason,
                        BlockProposalRejectError::WrongParent { .. }
                    ) {
                        self.global_state_lock
                            .pending_requests()
                            .resolve(&announced);
                    }
                    match rejection_reason {
                        // no need to punish and log if the fees are equal.  we just ignore the incoming proposal.
                        BlockProposalRejectError::InsufficientFee { current, received }
                            if Some(received) == current =>
                        {
                            debug!("ignoring new block proposal because the fee is equal to the present one");
                            return Ok(KEEP_CONNECTION_ALIVE);
                        }
                        _ => {
                            warn!("Rejecting new block proposal:\n{rejection_reason}");
                            self.punish(NegativePeerSanction::NonFavorableBlockProposal)
                                .await?;
                            return Ok(KEEP_CONNECTION_ALIVE);
                        }
                    }
                };

                // Is the proposal valid?
                let network = self.global_state_lock.cli().network;
                if !new_proposal.is_valid(&tip, self.now(), network).await {
                    self.punish(NegativePeerSanction::InvalidBlockProposal)
                        .await?;
                    return Ok(KEEP_CONNECTION_ALIVE);
                }
                self.global_state_lock
                    .pending_requests()
                    .resolve(&announced);

                self.send_to_main(PeerTaskToMain::BlockProposal(new_proposal), line!())
                    .await?;

                // Valuable, new, hard-to-produce information. Reward peer.
                self.reward(PositivePeerSanction::NewBlockProposal)?;

                Ok(KEEP_CONNECTION_ALIVE)
            }
            PeerMessage::SyncCoverage(transfer_sync_bit_mask) => {
                log_slow_scope!(fn_name!() + "::PeerMessage::SyncCoverage");

                // Test if sync mode is active.
                if self
                    .global_state_lock
                    .lock_guard()
                    .await
                    .net
                    .sync_anchor
                    .is_some()
                {
                    // Decode
                    let Ok(synchronization_bit_mask) =
                        SynchronizationBitMask::try_from(transfer_sync_bit_mask)
                    else {
                        // decode failure: peer sent malicious bit mask
                        self.punish(NegativePeerSanction::InvalidSyncCoverage)
                            .await?;
                        return Ok(KEEP_CONNECTION_ALIVE);
                    };

                    // Pass bit mask on to main loop for relaying to sync loop.
                    self.to_main_tx
                        .send(PeerTaskToMain::SyncCoverage(
                            synchronization_bit_mask,
                            self.peer_id,
                        ))
                        .await?;
                } else {
                    warn!(
                        "Got synchronization bit mask (coverage) from peer, but not in sync mode."
                    );
                }

                Ok(KEEP_CONNECTION_ALIVE)
            }

            // `PeerMessage` is `#[non_exhaustive]`, so a wildcard arm is
            // required. In practice this is a safety net for a variant that was
            // added to the protocol but not wired up here: log loudly and keep
            // the connection alive rather than dropping the peer.
            unhandled => {
                error!(
                    "Received unhandled peer message '{}' from peer {}",
                    unhandled.get_type(),
                    self.peer_id
                );
                Ok(KEEP_CONNECTION_ALIVE)
            }
        }
    }

    /// send msg to main via mpsc channel `to_main_tx` and logs if slow.
    ///
    /// the channel could potentially fill up in which case the send() will
    /// block until there is capacity.  we wrap the send() so we can log if
    /// that ever happens to the extent it passes slow-scope threshold.
    async fn send_to_main(
        &self,
        msg: PeerTaskToMain,
        line: u32,
    ) -> Result<(), tokio::sync::mpsc::error::SendError<PeerTaskToMain>> {
        // we measure across the send() in case the channel ever fills up.
        log_slow_scope!(fn_name!() + &format!("peer_loop.rs:{}", line));

        self.to_main_tx.send(msg).await
    }

    /// Handle message from main task. The boolean return value indicates if
    /// the connection should be closed.
    ///
    /// Locking:
    ///   * acquires `global_state_lock` for read
    async fn handle_main_task_message<S>(
        &mut self,
        msg: MainToPeerTask,
        peer: &mut S,
        peer_state_info: &mut MutablePeerState,
    ) -> Result<bool>
    where
        S: Sink<PeerMessage> + TryStream<Ok = PeerMessage> + Unpin,
        <S as Sink<PeerMessage>>::Error: std::error::Error + Sync + Send + 'static,
        <S as TryStream>::Error: std::error::Error,
    {
        debug!("Handling {} message from main in peer loop", msg.get_type());
        match msg {
            MainToPeerTask::Block(block) => {
                // We don't currently differentiate whether a new block came from a peer, or from our
                // own miner. It's always shared through this logic.
                let new_block_height = block.kernel.header.height;
                if new_block_height > peer_state_info.highest_shared_block_height {
                    peer_state_info.highest_shared_block_height = new_block_height;
                    let notification = self.block_notification(&block);
                    debug!("Sending {}", notification.get_type());
                    peer.send(notification).await?;
                }
                Ok(KEEP_CONNECTION_ALIVE)
            }
            MainToPeerTask::RequestArchivalMutatorSet {
                target_peer,
                block_hash,
                msa_after: expected,
            } => {
                log_slow_scope!(fn_name!() + "::MainToPeerTask::RequestArchivalMutatorSet");
                if target_peer != self.peer_id {
                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                let Some(work) = self.peer_handshake_data.archival_mutator_set_work() else {
                    warn!("Peer does not serve archival mutator set. Not asking.");
                    return Ok(KEEP_CONNECTION_ALIVE);
                };
                if work > MAX_ARCHIVAL_MUTATOR_SET_WORK {
                    warn!("Peer wants 2^{work} hashes for archival mutator set. Not asking.");
                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                // Keep node responsive while finding the nonce.
                let requester = self.own_ams_part().await;
                let server = self.peer_ams_party();
                let target = ArchivalMutatorSetRequest::target(work);
                let request = tokio::task::spawn_blocking(move || {
                    ArchivalMutatorSetRequest::solve(
                        block_hash,
                        0,
                        requester,
                        server,
                        target,
                        Digest::default(),
                    )
                })
                .await?;
                peer_state_info.archival_mutator_set_download = Some(ArchivalMutatorSetDownload {
                    block_hash,
                    expected,
                    nonce: request.nonce,
                    next_offset: 0,
                    requested_at: self.now(),
                });
                peer.send(PeerMessage::ArchivalMutatorSetRequest(request))
                    .await?;

                // A peer does not tell that it refuses, which it does if its
                // tip has changed. Since it answers in order, its tip reveals
                // the refusal.
                peer.send(PeerMessage::BlockNotificationRequest).await?;
                Ok(KEEP_CONNECTION_ALIVE)
            }
            MainToPeerTask::RequestBlockByHeight {
                target_peer,
                height,
            } => {
                log_slow_scope!(fn_name!() + "::MainToPeerTask::RequestBlockByHeight");
                // Only ask one of the peers about the batch of blocks
                if target_peer != self.peer_id {
                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                if height.is_genesis() {
                    error!("Requested the genesis block from another peer. This should never happen. Programmer error.");
                    std::process::exit(255);
                }

                // If this node is syncing, request a validated block.
                let anchor = self
                    .global_state_lock
                    .lock_guard()
                    .await
                    .net
                    .sync_anchor
                    .as_ref()
                    .map(|sync_anchor| sync_anchor.block_mmr.clone());
                if let Some(anchor) = anchor {
                    peer.send(PeerMessage::ValidatedBlockRequestByHeight(
                        ValidatedBlockRequestByHeight { height, anchor },
                    ))
                    .await?;

                    debug!(
                        "sent validated-block-request-by-height ({height}) to peer {target_peer}"
                    );
                } else {
                    peer.send(PeerMessage::BlockRequestByHeight(height)).await?;

                    debug!("sent block-request-by-height ({height}) to peer {target_peer}");
                }

                Ok(KEEP_CONNECTION_ALIVE)
            }
            MainToPeerTask::PeerSynchronizationTimeout(peer_id) => {
                log_slow_scope!(fn_name!() + "::MainToPeerTask::PeerSynchronizationTimeout");

                if self.peer_id != peer_id {
                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                self.punish(NegativePeerSanction::SynchronizationTimeout)
                    .await?;

                // If this peer failed the last synchronization attempt, we only
                // sanction, we don't disconnect.
                Ok(KEEP_CONNECTION_ALIVE)
            }
            MainToPeerTask::Disconnect(peer_id) => {
                log_slow_scope!(fn_name!() + "::MainToPeerTask::Disconnect");

                // Only disconnect from the peer the main task requested a disconnect for.
                if peer_id != self.peer_id {
                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                peer.send(PeerMessage::Bye).await?;

                Ok(DISCONNECT_CONNECTION)
            }
            MainToPeerTask::DisconnectAll() => {
                peer.send(PeerMessage::Bye).await?;

                Ok(DISCONNECT_CONNECTION)
            }
            MainToPeerTask::TransactionNotification(transaction_notification) => {
                if !self.peer_tx_relay {
                    debug!("Not announcing transaction to this peer");
                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                debug!("Sending PeerMessage::TransactionNotification");
                peer.send(PeerMessage::TransactionNotification(
                    transaction_notification,
                ))
                .await?;
                debug!("Sent PeerMessage::TransactionNotification");
                Ok(KEEP_CONNECTION_ALIVE)
            }
            MainToPeerTask::LinkTxNotification(link_tx_notification) => {
                if !self.peer_tx_relay {
                    debug!("Not announcing link transaction to this peer");
                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                debug!("Sending PeerMessage::LinkTxNotification");
                peer.send(PeerMessage::LinkTxNotification(link_tx_notification))
                    .await?;
                Ok(KEEP_CONNECTION_ALIVE)
            }
            MainToPeerTask::BlockProposalNotification(block_proposal_notification) => {
                debug!("Sending PeerMessage::BlockProposalNotification");
                peer.send(PeerMessage::BlockProposalNotification(
                    block_proposal_notification,
                ))
                .await?;
                debug!("Sent PeerMessage::BlockProposalNotification");
                Ok(KEEP_CONNECTION_ALIVE)
            }
            MainToPeerTask::RequestBlockBatch {
                target_peer,
                mut request,
            } => {
                if target_peer != self.peer_id {
                    return Ok(KEEP_CONNECTION_ALIVE);
                }

                // Don't exceed the number of blocks a peer serves per minute.
                let elapsed = peer_state_info
                    .block_batch_requested_at
                    .map_or(BLOCK_BATCH_REQUEST_INTERVAL, |then| then.elapsed());
                tokio::time::sleep(BLOCK_BATCH_REQUEST_INTERVAL.saturating_sub(elapsed)).await;
                peer_state_info.block_batch_requested_at = Some(std::time::Instant::now());

                request.max_response_len =
                    cmp::min(request.max_response_len, STANDARD_BLOCK_BATCH_SIZE);
                peer.send(PeerMessage::BlockRequestBatch(request)).await?;
                Ok(KEEP_CONNECTION_ALIVE)
            }
            MainToPeerTask::RequestTip => {
                self.request_tip_if_searching(peer, peer_state_info).await?;
                Ok(KEEP_CONNECTION_ALIVE)
            }
            MainToPeerTask::RequestBlockNotification => {
                debug!("Sending PeerMessage::BlockNotificationRequest");
                peer.send(PeerMessage::BlockNotificationRequest).await?;
                debug!("Sent PeerMessage::BlockNotificationRequest");
                Ok(KEEP_CONNECTION_ALIVE)
            }
            MainToPeerTask::SyncCoverage {
                coverage,
                peer_handle,
            } => {
                if self.peer_id == peer_handle {
                    peer.send(PeerMessage::SyncCoverage(coverage.into()))
                        .await?;
                }
                Ok(KEEP_CONNECTION_ALIVE)
            }
            MainToPeerTask::UnableToServeValidatedBlock { peer_handle } => {
                if self.peer_id == peer_handle {
                    peer.send(PeerMessage::UnableToSatisfyBatchRequest).await?;
                }
                Ok(KEEP_CONNECTION_ALIVE)
            }
            MainToPeerTask::SyncBlock {
                block,
                peer_handle,
                auth_path,
            } => {
                if self.peer_id == peer_handle {
                    let transfer_block = TransferBlock::try_from(*block)
                        .expect("block fetched from sync loop should be castable into transfer block because that's where it came from");

                    // An authentication path is only produced when the
                    // requester asked with an anchor, which only peers that
                    // understand `ValidatedBlock` do.
                    match auth_path {
                        Some(auth_path) => {
                            peer.send(PeerMessage::ValidatedBlock(Box::new((
                                transfer_block,
                                auth_path,
                            ))))
                            .await?;
                        }
                        None => {
                            peer.send(PeerMessage::Block(Box::new(transfer_block)))
                                .await?;
                        }
                    }
                }
                Ok(KEEP_CONNECTION_ALIVE)
            }
        }
    }

    /// Ask the peer for a block to start from, if one is searched for.
    ///
    /// Does nothing if the peer opened the connection, or if it cannot provide
    /// both the block and the archival mutator set.
    async fn request_tip_if_searching<S>(
        &self,
        peer: &mut S,
        peer_state_info: &mut MutablePeerState,
    ) -> Result<()>
    where
        S: Sink<PeerMessage> + Unpin,
        <S as Sink<PeerMessage>>::Error: std::error::Error + Sync + Send + 'static,
    {
        let am_searching = self
            .global_state_lock
            .lock(|s| s.net.tip_search.is_some())
            .await;
        let handshake = &self.peer_handshake_data;
        let is_suitable = !self.inbound_connection
            && handshake.version.serves_tip_with_parent_accumulator()
            && handshake
                .archival_mutator_set_work()
                .is_some_and(|work| work <= MAX_ARCHIVAL_MUTATOR_SET_WORK);
        if am_searching && is_suitable {
            peer.send(PeerMessage::TipWithParentAccumulatorRequest)
                .await?;
            peer_state_info.tip_requested = true;
        }

        Ok(())
    }

    /// Ask the peer for its tip if this is a light node that must download
    /// blocks to catch up with the announced block, and is not doing so already.
    async fn request_tip_if_behind<S>(
        &self,
        announced: &PeerBlockNotification,
        peer: &mut S,
        peer_state_info: &mut MutablePeerState,
    ) -> Result<()>
    where
        S: Sink<PeerMessage> + Unpin,
        <S as Sink<PeerMessage>>::Error: std::error::Error + Sync + Send + 'static,
    {
        let now = self.now();
        let is_behind = self
            .global_state_lock
            .lock(|s| {
                s.should_catch_up_with(announced.height, announced.cumulative_proof_of_work, now)
            })
            .await;
        let version = self.peer_handshake_data.version;
        if is_behind && version.serves_tip_with_parent_accumulator() {
            peer.send(PeerMessage::TipWithParentAccumulatorRequest)
                .await?;
            peer_state_info.tip_requested = true;
        }

        Ok(())
    }

    /// Pass the peer's tip to the main loop if it is valid, and if this node
    /// searches for a block to start from or must catch up with the peer. Punish
    /// the peer if the tip was not requested, or is invalid.
    async fn receive_tip(
        &self,
        response: BlockWithParentAccumulator,
        peer_state_info: &mut MutablePeerState,
    ) -> Result<()> {
        if !std::mem::take(&mut peer_state_info.tip_requested) {
            warn!("Got a tip with parent accumulator that was not requested");
            self.punish(NegativePeerSanction::UnwantedMessage).await?;
            return Ok(());
        }

        let header = response.block.header;
        let now = self.now();
        let is_needed = self
            .global_state_lock
            .lock(|s| {
                s.net.tip_search.is_some()
                    || s.should_catch_up_with(header.height, header.cumulative_proof_of_work, now)
            })
            .await;
        if !is_needed {
            debug!("Ignoring tip with parent accumulator; it is not needed");
            return Ok(());
        }

        let BlockWithParentAccumulator {
            block,
            parent_accumulator,
        } = response;
        let block = match Block::try_from(block) {
            Ok(block) => block,
            Err(e) => {
                warn!("Peer sent invalid block: {e:?}");
                self.punish(NegativePeerSanction::InvalidTransferBlock)
                    .await?;
                return Ok(());
            }
        };

        let network = self.global_state_lock.cli().network;
        let validation = block
            .validate_tip_with_chain_proof(&parent_accumulator, self.now(), network)
            .await;
        let work_since_activation = match validation {
            Ok(work_since_activation) => work_since_activation,
            Err(error) => {
                warn!("Tip from {} is invalid: {error}", self.peer_id);
                self.punish(NegativePeerSanction::InvalidBlock((
                    block.header().height,
                    block.hash(),
                )))
                .await?;
                return Ok(());
            }
        };

        let candidate = TipCandidate {
            block,
            parent_accumulator,
            work_since_activation,
        };
        self.to_main_tx
            .send(PeerTaskToMain::TipCandidate(
                self.peer_id,
                Box::new(candidate),
            ))
            .await?;

        Ok(())
    }

    /// The block MMR that blocks from this peer must be authenticated against,
    /// if this node is catching up with the peer.
    async fn anchor_for_catching_up(&self) -> Option<MmrAccumulator> {
        self.global_state_lock
            .lock(|s| {
                s.net
                    .light_state_catch_up
                    .as_ref()
                    .filter(|catch_up| catch_up.peer == self.peer_id)
                    .map(|catch_up| catch_up.anchor.clone())
            })
            .await
    }

    /// Pass blocks that were requested to catch up with the peer to the main
    /// loop. Punish the peer if the blocks were not requested, do not form a
    /// path from a recent tip, or do not lead to the peer's tip.
    ///
    /// If the blocks have too little work to replace the own tip, tell the main
    /// loop that this node cannot connect to the peer's tip.
    ///
    /// The peer's tip is valid, and so are all its ancestors. The proofs of the
    /// blocks are not verified.
    ///
    /// # Panics
    ///
    ///  - Panics if called with the empty list.
    async fn receive_catch_up_blocks(
        &mut self,
        authenticated_blocks: Vec<(TransferBlock, MmrMembershipProof)>,
    ) -> Result<()> {
        let Some(anchor) = self.anchor_for_catching_up().await else {
            warn!("Received a batch of blocks that was not requested");
            return self
                .punish(NegativePeerSanction::ReceivedBatchBlocksOutsideOfSync)
                .await;
        };

        let mut parent = authenticated_blocks[0].0.header.prev_block_digest;
        let is_connected = self
            .global_state_lock
            .lock(|s| s.chain.recent_mutator_sets().contains_block(parent))
            .await;
        if !is_connected {
            warn!("Received a batch of blocks that does not start at a recent tip");
            return self
                .punish(NegativePeerSanction::BatchBlocksInvalidStartHeight)
                .await;
        }

        let mut blocks = vec![];
        for (transfer_block, membership_proof) in authenticated_blocks {
            let Ok(block) = Block::try_from(transfer_block) else {
                warn!("Received invalid transfer block from peer");
                return self
                    .punish(NegativePeerSanction::InvalidTransferBlock)
                    .await;
            };
            let is_ancestor = membership_proof.verify(
                block.header().height.into(),
                block.hash(),
                &anchor.peaks(),
                anchor.num_leafs(),
            );
            if !is_ancestor || block.header().prev_block_digest != parent {
                warn!("Received block does not lead to the peer's tip");
                return self
                    .punish(NegativePeerSanction::InvalidBlockMmrAuthentication)
                    .await;
            }

            parent = block.hash();
            blocks.push(block);
        }

        // The last block can be a recent tip already, if it was also received
        // from another peer.
        let is_passed = self.pass_valid_blocks_to_main_loop(blocks).await?.is_some();
        let is_recent_tip = self
            .global_state_lock
            .lock(|s| s.chain.recent_mutator_sets().contains_block(parent))
            .await;
        if !is_passed && !is_recent_tip {
            self.to_main_tx
                .send(PeerTaskToMain::CannotConnectToTipOf(self.peer_id))
                .await?;
        }

        Ok(())
    }

    /// Give up the download of the peer's archival mutator set, if the peer
    /// refused to start it. It did if it announces another block than the one
    /// the set was requested for before it has sent anything.
    async fn give_up_refused_download(
        &self,
        announced_block: Digest,
        peer_state_info: &mut MutablePeerState,
    ) -> Result<()> {
        let is_refused = peer_state_info
            .archival_mutator_set_download
            .as_ref()
            .is_some_and(|download| {
                download.next_offset == 0 && download.block_hash != announced_block
            });
        if is_refused {
            info!("Peer has a new tip, and refused to send its archival mutator set");
            peer_state_info.archival_mutator_set_download = None;
            self.to_main_tx
                .send(PeerTaskToMain::ArchivalMutatorSetRefused(self.peer_id))
                .await?;
        }

        Ok(())
    }

    /// Whether the peer has taken too long to send the next part of its archival
    /// mutator set.
    fn download_is_stalled(&self, peer_state_info: &MutablePeerState) -> bool {
        peer_state_info
            .archival_mutator_set_download
            .as_ref()
            .is_some_and(|download| {
                self.now() - download.requested_at > ARCHIVAL_MUTATOR_SET_FRAME_TIMEOUT
            })
    }

    /// Loop for the peer tasks. Awaits either a message from the peer or a
    /// message from main over the main-to-peer-tasks broadcast channel.
    async fn run<S>(
        &mut self,
        mut peer: S,
        mut from_main_rx: broadcast::Receiver<MainToPeerTask>,
        peer_state_info: &mut MutablePeerState,
    ) -> Result<()>
    where
        S: Sink<PeerMessage> + TryStream<Ok = PeerMessage> + Unpin,
        <S as Sink<PeerMessage>>::Error: std::error::Error + Sync + Send + 'static,
        <S as TryStream>::Error: std::error::Error + 'static,
    {
        // If we are in sync mode, tell the main loop there is a new peer so
        // that it can relay the message to the sync loop. Should not happen
        // while global state lock is being held, as the channel message sending
        // might (theoretically) be blocked.
        let (is_syncing, own_cumulative_proof_of_work) = self
            .global_state_lock
            .lock(|s| {
                (
                    s.net.sync_anchor.is_some(),
                    s.chain.tip().header().cumulative_proof_of_work,
                )
            })
            .await;
        if is_syncing {
            debug!("We are syncing, so tell the sync loop about the new peer.");
            self.to_main_tx
                .send(PeerTaskToMain::NewPeer(self.peer_id))
                .await?;
        }

        self.request_tip_if_searching(&mut peer, peer_state_info)
            .await?;

        // If peer indicates more canonical block, request a block notification
        // to catch up ASAP.
        if self.peer_handshake_data.tip_header.cumulative_proof_of_work
            > own_cumulative_proof_of_work
        {
            peer.send(PeerMessage::BlockNotificationRequest).await?;
        }

        // A guesser asks for the peer's block proposal, to start guessing
        // without waiting for the next composition.
        if self.global_state_lock.cli().guess
            && self
                .peer_handshake_data
                .version
                .answers_block_proposal_notification_requests()
        {
            peer.send(PeerMessage::BlockProposalNotificationRequest)
                .await?;
        }

        // Requests that other peers fail to answer are taken over by this
        // peer, if it announced the same object. Checked at this rate.
        let retry_period = BLOCK_REQUEST_TIMEOUT / 10;
        let mut retry_stale_requests =
            tokio::time::interval_at(tokio::time::Instant::now() + retry_period, retry_period);
        retry_stale_requests.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            select! {
                // Take over requests that other peers did not answer in time.
                _ = retry_stale_requests.tick() => {
                    if self.download_is_stalled(peer_state_info) {
                        warn!("Closing connection to {}: no archival mutator set received", self.peer_id);
                        break;
                    }
                    self.request_due_objects(&mut peer).await?;
                }

                // Handle peer messages
                peer_message = peer.try_next() => {
                    let peer_address = self.peer_id;
                    let peer_message = match peer_message {
                        Ok(message) => message,
                        Err(err) => {
                            if is_transport_error(&err) {
                                info!("Connection to peer {peer_address} lost: {err}");
                                break;
                            }

                            // The rest of the frame cannot be read, so the
                            // connection is of no further use.
                            if let Some(oversized) = OversizedFrame::behind(&err) {
                                warn!("Closing connection to {peer_address}: {oversized}");
                                self.punish(NegativePeerSanction::OversizedBlock).await?;
                                break;
                            }

                            // Don't disconnect if message type is unknown, as
                            // this allows the adding of new message types in
                            // the future.
                            warn!("Error when receiving from peer: {peer_address}. Error: {err}");
                            self.punish(NegativePeerSanction::InvalidMessage).await?;
                            continue;
                        }
                    };
                    let Some(peer_message) = peer_message else {
                        info!("Peer {peer_address} closed connection.");
                        break;
                    };

                    let (syncing, catching_up, frozen) = self
                        .global_state_lock
                        .lock(|s| {
                            (
                                s.net.sync_anchor.is_some(),
                                s.net.light_state_catch_up.is_some(),
                                s.net.freeze,
                            )
                        })
                        .await;
                    let message_type = peer_message.get_type();
                    if syncing && peer_message.ignore_during_sync() {
                        debug!(
                            "Ignoring {message_type} message when syncing, from {peer_address}",
                        );
                        continue;
                    }
                    let answers_batch_request = matches!(
                        peer_message,
                        PeerMessage::BlockResponseBatch(_) | PeerMessage::UnableToSatisfyBatchRequest
                    );
                    let is_expected = syncing || catching_up && answers_batch_request;
                    if peer_message.ignore_when_not_sync() && !is_expected {
                        debug!(
                            "Ignoring {message_type} message when not syncing, from {peer_address}",
                        );
                        continue;
                    }
                    if frozen && peer_message.ignore_on_freeze() {
                        debug!("Ignoring message because state updates have been paused.");
                        continue;
                    }

                    match self
                        .handle_peer_message(peer_message, &mut peer, peer_state_info)
                        .await
                    {
                        Ok(false) => {}
                        Ok(true) => {
                            info!("Closing connection to {peer_address}");
                            break;
                        }
                        Err(err) if err.is::<PeerRefused>() => {
                            info!("Closing connection to {peer_address}: {err}.");
                            return Err(err);
                        }
                        Err(err) => {
                            warn!("Closing connection to {peer_address} because of error {err}.");
                            return Err(err);
                        }
                    };
                }

                // Handle messages from main task
                main_msg_res = from_main_rx.recv() => {
                    let main_msg = main_msg_res.unwrap_or_else(|err| {
                        let err_msg = format!("Failed to read from main loop: {err}");
                        error!(err_msg);
                        panic!("{err_msg}");
                    });

                    let frozen = self.global_state_lock.lock_guard().await.net.freeze;
                    if frozen && main_msg.ignore_on_freeze() {
                        warn!("Peer loop ignores message from main loop because state updates have been paused");
                        continue;
                    }

                    let close_connection = self
                        .handle_main_task_message(main_msg, &mut peer, peer_state_info)
                        .await
                        .unwrap_or_else(|err| {
                            warn!("handle_main_task_message returned an error: {err}");
                            true
                        });

                    if close_connection {
                        info!(
                            "handle_main_task_message is closing the connection to {}",
                            self.peer_id
                        );
                        break;
                    }
                }
            }
        }

        Ok(())
    }

    /// Function called before entering the peer loop. Reads the potentially stored
    /// peer standing from the database and does other book-keeping before entering
    /// its final resting place: the `peer_loop`. Note that the peer has already been
    /// accepted for a connection for this loop to be entered. So we don't need
    /// to check the standing again.
    ///
    /// This function is shared between the legacy and libp2p network stacks.
    pub(crate) async fn run_wrapper<S>(
        &mut self,
        peer: S,
        from_main_rx: broadcast::Receiver<MainToPeerTask>,
    ) -> Result<()>
    where
        S: Sink<PeerMessage> + TryStream<Ok = PeerMessage> + Unpin,
        <S as Sink<PeerMessage>>::Error: std::error::Error + Sync + Send + 'static,
        <S as TryStream>::Error: std::error::Error + 'static,
    {
        let cli_args = self.global_state_lock.cli().clone();

        let maybe_ip = attributable_ip(&self.peer_address);
        let standing = if let Some(ip) = maybe_ip {
            self.global_state_lock
                .peers()
                .stored_standing(ip)
                .await
                .unwrap_or_else(|| PeerStanding::new(cli_args.peer_tolerance))
        } else {
            PeerStanding::new(cli_args.peer_tolerance)
        };

        // Refuse a peer in bad standing, unless the operator listed it.
        if standing.is_bad() && !cli_args.peers.contains(&self.peer_address) {
            bail!("Refusing peer in bad standing: {}", self.peer_address);
        }

        // Add peer to peer map
        let peer_connection_info = PeerConnectionInfo::new(
            self.peer_handshake_data.listen_port,
            self.peer_address.clone(),
            self.inbound_connection,
        );
        let new_peer = PeerInfo::new(
            peer_connection_info,
            &self.peer_handshake_data,
            SystemTime::now(),
            cli_args.peer_tolerance,
        )
        .with_standing(standing);

        // Multiple tasks might attempt to set up a connection concurrently. So
        // even though we've checked that this connection is allowed, this check
        // could have been invalidated by another task, for one accepting an
        // incoming connection from a peer we're currently connecting to. So we
        // need to make the a check again while holding a write-lock, since
        // we're modifying `peer_map` here. Holding a read-lock doesn't work
        // since it would have to be dropped before acquiring the write-lock.
        self.global_state_lock
            .peers()
            .with_connected_mut(|peer_map| {
                if peer_map
                    .values()
                    .any(|pi| pi.instance_id() == self.peer_handshake_data.instance_id)
                {
                    bail!("Already connected to peer with this instance ID. Aborting connection.");
                }

                if peer_map.len() >= cli_args.max_num_peers {
                    bail!("Attempted to connect to more peers than allowed. Aborting connection.");
                }

                if peer_map.contains_key(&self.peer_id) {
                    bail!("Already connected to peer with this peer ID. Aborting connection.");
                }

                if let (true, Some(cap), Some(ip)) =
                    (self.inbound_connection, cli_args.max_connections_per_ip, maybe_ip)
                {
                    let from_same_ip = peer_map
                        .values()
                        .filter(|pi| attributable_ip(&pi.address()) == Some(ip))
                        .count();
                    if from_same_ip >= cap {
                        bail!("Attempted to connect to more peers from {ip} than allowed. Aborting connection.");
                    }
                }

                // Inserting a peer into the peer map is where the connection is
                // considered fully established on the application level. This code
                // is prohibited from crashing or returning between here and the
                // connection-close callback below since the code must guarantee
                // that peers are always removed from this map when they are
                // disconnected, for any reason.
                peer_map.insert(self.peer_id, new_peer);
                Ok::<_, anyhow::Error>(())
            })?;

        // `MutablePeerState` contains the part of the peer-loop's state that is mutable
        let mut peer_state = MutablePeerState::new(self.peer_handshake_data.tip_header.height);

        // Run the peer loop inside a catch-unwind, so that we can guarantee
        // that the close-callback is run afterwards -- even in the case of
        // panic.
        let panic_result = std::panic::AssertUnwindSafe(async {
            self.run(peer, from_main_rx, &mut peer_state).await
        })
        .catch_unwind()
        .await;

        debug!("Exited peer loop for {}", self.peer_id);

        let peer_loop_result = match panic_result {
            Ok(inner_res) => inner_res,
            Err(e) => {
                error!(
                    "Peer task for {} panicked. Invoking close connection callback",
                    self.peer_id
                );
                error!("{e:?}");

                Ok(())
            }
        };

        // The peer is removed from the peer map in this callback, effectively
        // ending the connection.
        close_peer_connected_callback(
            self.global_state_lock.clone(),
            self.peer_address.clone(),
            &self.to_main_tx,
        )
        .await;

        debug!("Ending peer loop for {}", self.peer_id);

        // Return any error that `run` returned. Returning and not suppressing errors is a quite nice
        // feature to have for testing purposes.
        peer_loop_result
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use libp2p::multiaddr::Protocol;
    use macro_rules_attr::apply;
    use neptune_consensus::proof_abstractions::tx_proving_capability::TxProvingCapability;
    use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;
    use neptune_mempool::upgrade_priority::UpgradePriority;
    use neptune_p2p::peer::handshake_data::VersionString;
    use neptune_p2p::peer::peer_info::pseudorandom_peer_id;
    use neptune_p2p::peer::transaction_notification::TransactionNotification;
    use neptune_p2p::peer::Sanction;
    use neptune_primitives::network::Network;
    use neptune_wallet::wallet_entropy::WalletEntropy;
    use rand::rngs::StdRng;
    use rand::RngExt;
    use rand::SeedableRng;
    use tokio::sync::mpsc::error::TryRecvError;
    use tracing_test::traced_test;

    use super::*;
    use crate::application::config::cli_args;
    use crate::application::config::parser::multiaddr::socketaddr_to_multiaddr;
    use crate::state::transaction::tx_creation_config::TxCreationConfig;
    use crate::tests::shared::blocks::fake_valid_block_for_tests;
    use crate::tests::shared::blocks::fake_valid_sequence_of_blocks_for_tests;
    use crate::tests::shared::globalstate::get_dummy_handshake_data_for_genesis;
    use crate::tests::shared::globalstate::get_dummy_peer_connection_data_genesis;
    use crate::tests::shared::globalstate::get_dummy_socket_address;
    use crate::tests::shared::globalstate::get_test_genesis_setup;
    use crate::tests::shared::mock_tx::invalid_empty_single_proof_transaction;
    use crate::tests::shared::Action;
    use crate::tests::shared::Mock;
    use crate::tests::shared_tokio_runtime;
    use crate::MAGIC_STRING_REQUEST;

    impl PeerLoopHandler {
        /// Allows for mocked timestamps such that time dependencies may be tested.
        #[allow(clippy::too_many_arguments)]
        pub(crate) fn with_mocked_time(
            to_main_tx: mpsc::Sender<PeerTaskToMain>,
            global_state_lock: GlobalStateLock,
            peer_id: PeerId,
            peer_address: Multiaddr,
            peer_handshake_data: HandshakeData,
            inbound_connection: bool,
            mocked_time: Timestamp,
        ) -> Self {
            Self {
                to_main_tx,
                global_state_lock,
                peer_id,
                peer_address,
                peer_handshake_data,
                inbound_connection,
                peer_tx_relay: peer_handshake_data.relays_transactions(),
                blocks_served: 0,
                blocks_served_since: SystemTime::UNIX_EPOCH,
                mock_now: Some(mocked_time),
                rng: StdRng::from_rng(&mut rand::rng()),
            }
        }

        /// Overwrite the random number generator object with a specific one.
        ///
        /// Useful for derandomizing tests.
        fn set_rng(&mut self, rng: StdRng) {
            self.rng = rng;
        }
    }

    #[traced_test]
    #[apply(shared_tokio_runtime)]
    async fn no_disconnect_on_invalid_message() {
        // This test is intended to simulate a deserialization error, which
        // would occur if the node is connected to a newer version of the
        // software which has new variants of `PeerMessage`. The intended
        // behavior is that a small punishment is applied but that the
        // connection stays open.
        let network = Network::Main;
        let mock = Mock::new(vec![Action::ReadError, Action::Read(PeerMessage::Bye)]);

        let (
            peer_broadcast_tx,
            _from_main_rx_clone,
            to_main_tx,
            _to_main_rx1,
            _,
            _,
            state_lock,
            hsd,
        ) = get_test_genesis_setup(1, cli_args::Args::default_with_network(network))
            .await
            .unwrap();

        let peer_address_sa = get_dummy_socket_address(2);
        let peer_address = socketaddr_to_multiaddr(peer_address_sa);
        let from_main_rx_clone = peer_broadcast_tx.subscribe();
        let mut peer_loop_handler = PeerLoopHandler::new(
            to_main_tx,
            state_lock.clone(),
            pseudorandom_peer_id(&peer_address_sa),
            peer_address,
            hsd,
            true,
        );
        peer_loop_handler
            .run_wrapper(mock, from_main_rx_clone)
            .await
            .unwrap();

        let peer_standing = state_lock
            .peers()
            .stored_standing(peer_address_sa.ip())
            .await;
        assert_eq!(
            NegativePeerSanction::InvalidMessage.severity(),
            peer_standing.unwrap().standing
        );
        assert_eq!(
            NegativePeerSanction::InvalidMessage,
            peer_standing.unwrap().latest_punishment.unwrap().0
        );
    }

    #[apply(shared_tokio_runtime)]
    async fn concurrent_peer_loops_do_not_deadlock() {
        // Lots of punishing behavior and connections and disconnections while
        // other tasks take the global state lock for reading and writing. Meant
        // to catch a deadlock, or a lock held too long.
        const LONG_LIVED_PEERS: u8 = 12;
        const PUNISHMENTS_PER_PEER: usize = 500;
        const CHURN_ROUNDS: usize = 100;
        const CHURN_PEERS_PER_ROUND: u8 = 4;
        const LOCK_ROUNDS: usize = 10_000;

        fn peer_loop(
            to_main_tx: &mpsc::Sender<PeerTaskToMain>,
            state_lock: &GlobalStateLock,
            network: Network,
            peer_number: u8,
        ) -> PeerLoopHandler {
            let address = get_dummy_socket_address(peer_number);
            PeerLoopHandler::new(
                to_main_tx.clone(),
                state_lock.clone(),
                pseudorandom_peer_id(&address),
                socketaddr_to_multiaddr(address),
                get_dummy_handshake_data_for_genesis(network),
                peer_number.is_multiple_of(2),
            )
        }

        let network = Network::Main;
        let cli = cli_args::Args {
            max_num_peers: 100,
            ..cli_args::Args::default_with_network(network)
        };
        let (peer_broadcast_tx, _from_main_rx, to_main_tx, mut to_main_rx, _, _, state_lock, hsd) =
            get_test_genesis_setup(0, cli).await.unwrap();

        // Ensure the main loop channel is not filled up here. Don't read the
        // messages.
        let drain = tokio::spawn(async move { while to_main_rx.recv().await.is_some() {} });

        // An out-of-order handshake costs a punishment, which updates the
        // peer's standing under the connected-peers lock, and sends nothing to
        // the main loop.
        let punishable = PeerMessage::Handshake {
            magic_value: *MAGIC_STRING_REQUEST,
            data: Box::new(hsd),
        };

        let mut tasks = vec![];

        // Long-lived peers, punished on every message.
        for peer_number in 0..LONG_LIVED_PEERS {
            let mut actions: Vec<_> = (0..PUNISHMENTS_PER_PEER)
                .map(|_| Action::Read(punishable.clone()))
                .collect();
            actions.push(Action::Read(PeerMessage::Bye));
            let mut handler = peer_loop(&to_main_tx, &state_lock, network, peer_number);
            let from_main = peer_broadcast_tx.subscribe();
            tasks.push(tokio::spawn(async move {
                handler
                    .run_wrapper(Mock::new(actions), from_main)
                    .await
                    .unwrap();
            }));
        }

        // Peers that connect and disconnect right away, in rounds.
        tasks.push({
            let to_main_tx = to_main_tx.clone();
            let state_lock = state_lock.clone();
            let peer_broadcast_tx = peer_broadcast_tx.clone();
            tokio::spawn(async move {
                for _ in 0..CHURN_ROUNDS {
                    let mut round = vec![];
                    for k in 0..CHURN_PEERS_PER_ROUND {
                        let peer_number = LONG_LIVED_PEERS + k;
                        let mut handler = peer_loop(&to_main_tx, &state_lock, network, peer_number);
                        let from_main = peer_broadcast_tx.subscribe();
                        round.push(tokio::spawn(async move {
                            let stream = Mock::new(vec![Action::Read(PeerMessage::Bye)]);
                            handler.run_wrapper(stream, from_main).await.unwrap();
                        }));
                    }
                    for task in round {
                        task.await.unwrap();
                    }
                }
            })
        });

        // A task that keeps taking the global write lock, as block
        // processing does.
        tasks.push({
            let mut state_lock = state_lock.clone();
            tokio::spawn(async move {
                for _ in 0..LOCK_ROUNDS {
                    state_lock.lock_guard_mut().await.net.sync_status = SyncStatus::Unknown;
                    tokio::task::yield_now().await;
                }
            })
        });

        // A task that keeps reading the tip digest, as the RPC server does.
        tasks.push({
            let state_lock = state_lock.clone();
            tokio::spawn(async move {
                for _ in 0..LOCK_ROUNDS {
                    let _tip_digest = state_lock.lock(|s| s.chain.tip_hash()).await;
                    tokio::task::yield_now().await;
                }
            })
        });

        // A task that keeps reading the connected peers.
        tasks.push({
            let state_lock = state_lock.clone();
            tokio::spawn(async move {
                for _ in 0..LOCK_ROUNDS {
                    let _num_peers = state_lock.peers().len();
                    tokio::task::yield_now().await;
                }
            })
        });

        let outcomes = tokio::time::timeout(
            std::time::Duration::from_secs(60),
            futures::future::join_all(tasks),
        )
        .await
        .expect("peer loops must neither deadlock nor stall under contention");
        for outcome in outcomes {
            outcome.unwrap();
        }
        drain.abort();

        assert!(
            state_lock.peers().is_empty(),
            "every peer loop must have removed its peer"
        );
    }

    #[traced_test]
    #[apply(shared_tokio_runtime)]
    async fn peer_lost_before_the_loop_starts_is_still_removed_from_the_peer_map() -> Result<()> {
        // Claiming more work than our tip makes the node send a block
        // notification request first thing. The mock refuses that write, as a
        // peer that has already hung up would.
        //
        // Our tip: genesis
        // Peer tip: block 1
        use neptune_consensus::block::test_helpers::invalid_empty_block;

        let network = Network::Main;
        let (peer_broadcast_tx, _, to_main_tx, _to_main_rx, _, _, state_lock, mut hsd) =
            get_test_genesis_setup(0, cli_args::Args::default_with_network(network)).await?;

        hsd.tip_header = *invalid_empty_block(&Block::genesis(network), network).header();
        let mock = Mock::new(vec![]);
        let peer_address_sa = get_dummy_socket_address(0);
        let mut peer_loop_handler = PeerLoopHandler::new(
            to_main_tx,
            state_lock.clone(),
            pseudorandom_peer_id(&peer_address_sa),
            socketaddr_to_multiaddr(peer_address_sa),
            hsd,
            true,
        );

        assert!(peer_loop_handler
            .run_wrapper(mock, peer_broadcast_tx.subscribe())
            .await
            .is_err());
        assert!(state_lock.peers().is_empty());

        Ok(())
    }

    #[traced_test]
    #[apply(shared_tokio_runtime)]
    async fn test_peer_loop_bye() -> Result<()> {
        let mock = Mock::new(vec![Action::Read(PeerMessage::Bye)]);

        let (
            peer_broadcast_tx,
            _from_main_rx_clone,
            to_main_tx,
            _to_main_rx1,
            _,
            _,
            state_lock,
            hsd,
        ) = get_test_genesis_setup(2, cli_args::Args::default()).await?;

        let peer_address_sa = get_dummy_socket_address(2);
        let peer_address = socketaddr_to_multiaddr(peer_address_sa);
        let from_main_rx_clone = peer_broadcast_tx.subscribe();
        let mut peer_loop_handler = PeerLoopHandler::new(
            to_main_tx,
            state_lock.clone(),
            pseudorandom_peer_id(&peer_address_sa),
            peer_address,
            hsd,
            true,
        );
        peer_loop_handler
            .run_wrapper(mock, from_main_rx_clone)
            .await?;

        assert_eq!(
            2,
            state_lock.peers().len(),
            "peer map length must be back to 2 after goodbye"
        );

        Ok(())
    }

    mod peer_discovery {
        use std::str::FromStr;

        use neptune_p2p::peer::peer_info::pseudorandom_peer_id;

        use super::*;
        use crate::application::config::parser::multiaddr::socketaddr_to_multiaddr;
        use crate::tests::shared::globalstate::get_dummy_peer_outgoing;

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn dont_send_local_ips_in_response() {
            let network = Network::Main;

            let num_already_connected_peers = 0;
            let (
                peer_broadcast_tx,
                _from_main_rx_clone,
                to_main_tx,
                _to_main_rx,
                _,
                _,
                state_lock,
                hsd,
            ) = get_test_genesis_setup(
                num_already_connected_peers,
                cli_args::Args::default_with_network(network),
            )
            .await
            .unwrap();

            let local_sa_0 = std::net::SocketAddr::from_str("192.168.0.1:8080").unwrap();
            let peer_id_0 = pseudorandom_peer_id(&local_sa_0);
            state_lock
                .peers()
                .insert(peer_id_0, get_dummy_peer_outgoing(local_sa_0));

            let global_sa = std::net::SocketAddr::from_str("92.68.0.1:8080").unwrap();
            let global_pi = get_dummy_peer_outgoing(global_sa);
            let global_id = pseudorandom_peer_id(&global_sa);
            state_lock.peers().insert(global_id, global_pi.clone());

            let expected_response = vec![(global_sa, global_pi.instance_id())];
            let mock = Mock::new(vec![
                Action::Read(PeerMessage::PeerListRequest),
                Action::Write(PeerMessage::PeerListResponse(expected_response)),
                Action::Read(PeerMessage::Bye),
            ]);
            let from_main_rx_clone = peer_broadcast_tx.subscribe();
            let local_ip_1_sa = std::net::SocketAddr::from_str("192.168.0.4:8080").unwrap();
            let local_ip_1 = socketaddr_to_multiaddr(local_ip_1_sa);
            let mut peer_loop_handler = PeerLoopHandler::new(
                to_main_tx.clone(),
                state_lock.clone(),
                pseudorandom_peer_id(&local_ip_1_sa),
                local_ip_1,
                hsd,
                true,
            );
            peer_loop_handler
                .run_wrapper(mock, from_main_rx_clone)
                .await
                .unwrap();

            drop(to_main_tx);
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn test_peer_loop_peer_list() {
            let network = Network::Main;

            let num_already_connected_peers = 2;
            let (
                peer_broadcast_tx,
                _from_main_rx_clone,
                to_main_tx,
                _to_main_rx1,
                _,
                _,
                state_lock,
                _hsd,
            ) = get_test_genesis_setup(
                num_already_connected_peers,
                cli_args::Args::default_with_network(network),
            )
            .await
            .unwrap();

            let peer_infos = state_lock
                .peers()
                .snapshot()
                .into_values()
                .collect::<Vec<_>>();

            let (hsd2, sa2) = get_dummy_peer_connection_data_genesis(network, 2);
            let ma2 = socketaddr_to_multiaddr(sa2);
            let mut expected_response = vec![
                (
                    multiaddr_to_socketaddr(&peer_infos[0].address()).unwrap(),
                    peer_infos[0].instance_id(),
                ),
                (
                    multiaddr_to_socketaddr(&peer_infos[1].address()).unwrap(),
                    peer_infos[1].instance_id(),
                ),
                (sa2, hsd2.instance_id),
            ];
            expected_response.sort_by_cached_key(|x| x.0);

            let mock = Mock::new(vec![
                Action::Read(PeerMessage::PeerListRequest),
                Action::Write(PeerMessage::PeerListResponse(expected_response)),
                Action::Read(PeerMessage::Bye),
            ]);

            let from_main_rx_clone = peer_broadcast_tx.subscribe();

            let mut peer_loop_handler = PeerLoopHandler::new(
                to_main_tx,
                state_lock.clone(),
                pseudorandom_peer_id(&sa2),
                ma2,
                hsd2,
                true,
            );
            peer_loop_handler
                .run_wrapper(mock, from_main_rx_clone)
                .await
                .unwrap();

            assert_eq!(
                2,
                state_lock.peers().len(),
                "peer map must have length 2 after saying goodbye to peer 2"
            );
        }
    }

    mod blocks {
        use itertools::Itertools;
        use neptune_consensus::block::proof_of_work_puzzle::ProofOfWorkPuzzle;

        use super::*;
        use crate::tests::shared::blocks::fake_valid_block_proposal_successor_for_test;

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn different_genesis_test() -> Result<()> {
            // In this scenario a peer provides another genesis block than what has been
            // hardcoded. This should lead to the closing of the connection to this peer
            // and a ban.

            let network = Network::Testnet(42);
            let (
                _peer_broadcast_tx,
                from_main_rx_clone,
                to_main_tx,
                mut to_main_rx1,
                _,
                _,
                state_lock,
                hsd,
            ) = get_test_genesis_setup(0, cli_args::Args::default_with_network(network)).await?;
            assert_eq!(1000, state_lock.cli().peer_tolerance);
            let peer_address_sa = get_dummy_socket_address(0);

            // Although the database is empty, `get_latest_block` still returns the genesis block,
            // since that block is hardcoded.
            let mut different_genesis_block = state_lock
                .lock_guard()
                .await
                .chain
                .archival_state()
                .get_tip()
                .await;

            different_genesis_block.set_header_pow(StdRng::seed_from_u64(5550001).random());
            let [block_1_with_different_genesis] = fake_valid_sequence_of_blocks_for_tests(
                &different_genesis_block,
                Timestamp::hours(1),
                StdRng::seed_from_u64(5550001).random(),
                network,
            )
            .await;
            let mock = Mock::new(vec![Action::Read(PeerMessage::Block(Box::new(
                block_1_with_different_genesis.try_into().unwrap(),
            )))]);

            let mut peer_loop_handler = PeerLoopHandler::new(
                to_main_tx.clone(),
                state_lock.clone(),
                pseudorandom_peer_id(&peer_address_sa),
                socketaddr_to_multiaddr(peer_address_sa),
                hsd,
                true,
            );
            let res = peer_loop_handler
                .run_wrapper(mock, from_main_rx_clone)
                .await;
            assert!(
                res.is_err(),
                "run_wrapper must return failure when genesis is different"
            );

            match to_main_rx1.try_recv() {
                Ok(PeerTaskToMain::Ban(_)) => (),
                _ => {
                    panic!("Expected channel message to ban peer");
                }
            };

            drop(to_main_tx);

            let peer_standing = state_lock
                .peers()
                .stored_standing(peer_address_sa.ip())
                .await;
            assert_eq!(
                -i32::from(state_lock.cli().peer_tolerance),
                peer_standing.unwrap().standing
            );
            assert_eq!(
                NegativePeerSanction::DifferentGenesis,
                peer_standing.unwrap().latest_punishment.unwrap().0
            );

            Ok(())
        }

        /// Returns two blocks:
        /// - one with invalid PoW
        /// - one with valid PoW
        async fn pow_related_blocks(network: Network, predecessor: &Block) -> (Block, Block) {
            let rng = StdRng::seed_from_u64(5550001).random();
            let block = fake_valid_block_proposal_successor_for_test(
                predecessor,
                predecessor.header().timestamp + Timestamp::hours(1),
                rng,
                network,
            )
            .await;

            let difficulty = predecessor.header().difficulty;

            let mut invalid_pow = block.clone();
            invalid_pow.set_header_pow(Default::default());
            assert!(!invalid_pow.has_proof_of_work(network, predecessor.header()));

            let mut block_with_valid_gamma_pow = block.clone();
            let pow =
                ProofOfWorkPuzzle::new(block, difficulty).solve(ConsensusRuleSet::HardforkGamma);
            block_with_valid_gamma_pow.set_header_pow(pow);

            (invalid_pow, block_with_valid_gamma_pow)
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn handle_blocks_rejects_blocks_with_invalid_pow() {
            let network = Network::Testnet(42);
            let (
                _peer_broadcast_tx,
                _from_main_rx_clone,
                to_main_tx,
                _to_main_rx1,
                _,
                _,
                state_lock,
                hsd,
            ) = get_test_genesis_setup(1, cli_args::Args::default_with_network(network))
                .await
                .unwrap();
            let (peer_id, peer_info) = state_lock.peers().snapshot().into_iter().next().unwrap();
            let genesis: Block = Block::genesis(network);

            let mut peer_loop_handler = PeerLoopHandler::new(
                to_main_tx.clone(),
                state_lock.clone(),
                peer_id,
                peer_info.address(),
                hsd,
                true,
            );

            let (invalid_pow, valid_pow) = pow_related_blocks(network, &genesis).await;

            assert!(
                peer_loop_handler
                    .handle_blocks(vec![invalid_pow], genesis.clone())
                    .await
                    .unwrap()
                    .is_none(),
                "Must return None on invalid Pow"
            );

            assert_eq!(
                BlockHeight::genesis().next(),
                peer_loop_handler
                    .handle_blocks(vec![valid_pow], genesis.clone())
                    .await
                    .unwrap()
                    .unwrap(),
                "Must return Some(1) on valid Pow"
            );
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn known_block_is_not_validated_again() -> Result<()> {
            use neptune_consensus::block::test_helpers::invalid_empty_block;
            use neptune_consensus::block::BlockProof;
            use neptune_consensus::transaction::validity::neptune_proof::NeptuneProof;

            let network = Network::Main;
            let (
                _peer_broadcast_tx,
                from_main_rx_clone,
                to_main_tx,
                mut to_main_rx1,
                _,
                _,
                mut state_lock,
                hsd,
            ) = get_test_genesis_setup(0, cli_args::Args::default_with_network(network)).await?;
            let peer_address = get_dummy_socket_address(0);

            // A tip that fails validation: validating it again would punish
            // the peer.
            let mut tip = invalid_empty_block(&Block::genesis(network), network);
            tip.set_proof(BlockProof::SingleProof(NeptuneProof::invalid()));
            state_lock.set_new_tip(tip.clone()).await?;

            let mock = Mock::new(vec![
                Action::Read(PeerMessage::Block(Box::new(
                    tip.clone().try_into().unwrap(),
                ))),
                Action::Read(PeerMessage::Bye),
            ]);
            let mut peer_loop_handler = PeerLoopHandler::with_mocked_time(
                to_main_tx.clone(),
                state_lock.clone(),
                pseudorandom_peer_id(&peer_address),
                socketaddr_to_multiaddr(peer_address),
                hsd,
                true,
                tip.header().timestamp,
            );
            peer_loop_handler
                .run_wrapper(mock, from_main_rx_clone)
                .await?;

            match to_main_rx1.try_recv() {
                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => (),
                Ok(msg) => panic!(
                    "Unexpected message of type {} sent to main loop",
                    msg.get_type()
                ),
                Err(err) => panic!("Unexpected error: {err}"),
            };
            drop(to_main_tx);

            let standing = state_lock
                .peers()
                .stored_standing(peer_address.ip())
                .await
                .unwrap();
            assert_eq!(0, standing.standing, "a known block is not punished");

            Ok(())
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn block_without_valid_pow_test() -> Result<()> {
            // In this scenario, a block without a valid PoW is received. This block should be rejected
            // by the peer loop and a notification should never reach the main loop.

            let network = Network::Testnet(42);
            let (
                peer_broadcast_tx,
                _from_main_rx_clone,
                to_main_tx,
                mut to_main_rx1,
                _,
                _,
                state_lock,
                hsd,
            ) = get_test_genesis_setup(0, cli_args::Args::default_with_network(network)).await?;
            let peer_address = get_dummy_socket_address(0);

            let (no_pow, _valid_pow) = pow_related_blocks(network, &Block::genesis(network)).await;

            // Sending an invalid block will not necessarily result in a ban. This depends on the peer
            // tolerance that is set in the client. For this reason, we include a "Bye" here.
            let mock = Mock::new(vec![
                Action::Read(PeerMessage::Block(Box::new(
                    no_pow.clone().try_into().unwrap(),
                ))),
                Action::Read(PeerMessage::Bye),
            ]);

            let from_main_rx_clone = peer_broadcast_tx.subscribe();

            let mut peer_loop_handler = PeerLoopHandler::with_mocked_time(
                to_main_tx.clone(),
                state_lock.clone(),
                pseudorandom_peer_id(&peer_address),
                socketaddr_to_multiaddr(peer_address),
                hsd,
                true,
                no_pow.header().timestamp,
            );
            peer_loop_handler
                .run_wrapper(mock, from_main_rx_clone)
                .await
                .expect("sending (one) invalid block should not result in closed connection");

            // Verify that no further message was sent to main loop
            match to_main_rx1.try_recv() {
                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => (),
                Ok(msg) => panic!(
                    "Unexpected message of type {} sent to main loop",
                    msg.get_type()
                ),
                Err(err) => panic!("Unexpected error: {err}"),
            };

            // We need to have the transmitter in scope until we have received from it
            // otherwise the receiver will report the disconnected error when we attempt
            // to read from it. And the purpose is to verify that the channel is empty,
            // not that it has been closed.
            drop(to_main_tx);

            // Verify that peer standing was stored in database
            let standing = state_lock
                .peers()
                .stored_standing(peer_address.ip())
                .await
                .unwrap();
            assert!(
                standing.standing < 0,
                "Peer must be sanctioned for sending a bad block"
            );

            Ok(())
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn test_peer_loop_block_with_block_in_db() -> Result<()> {
            // The scenario tested here is that a client receives a block that is already
            // known and stored. The expected behavior is to ignore the block and not send
            // a message to the main task.

            let network = Network::Testnet(42);
            let (
                peer_broadcast_tx,
                _from_main_rx_clone,
                to_main_tx,
                mut to_main_rx1,
                _,
                _,
                mut alice,
                hsd,
            ) = get_test_genesis_setup(0, cli_args::Args::default_with_network(network)).await?;
            let peer_address = get_dummy_socket_address(0);
            let genesis_block: Block = Block::genesis(network);

            let now = genesis_block.header().timestamp + Timestamp::hours(1);
            let block_1 =
                fake_valid_block_for_tests(&alice, StdRng::seed_from_u64(5550001).random()).await;
            assert!(
                block_1.is_valid(&genesis_block, now, network).await,
                "Block must be valid for this test to make sense"
            );
            alice.set_new_tip(block_1.clone()).await?;

            let mock_peer_messages = Mock::new(vec![
                Action::Read(PeerMessage::Block(Box::new(
                    block_1.clone().try_into().unwrap(),
                ))),
                Action::Read(PeerMessage::Bye),
            ]);

            let from_main_rx_clone = peer_broadcast_tx.subscribe();

            let mut alice_peer_loop_handler = PeerLoopHandler::with_mocked_time(
                to_main_tx.clone(),
                alice.clone(),
                pseudorandom_peer_id(&peer_address),
                socketaddr_to_multiaddr(peer_address),
                hsd,
                false,
                block_1.header().timestamp,
            );
            alice_peer_loop_handler
                .run_wrapper(mock_peer_messages, from_main_rx_clone)
                .await?;

            match to_main_rx1.try_recv() {
                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => (),
                _ => bail!("Block notification must not be sent for block with invalid PoW"),
            };
            drop(to_main_tx);

            if !alice.peers().is_empty() {
                bail!("peer map must be empty after closing connection gracefully");
            }

            Ok(())
        }

        /// Two handshakes from one IP can both pass admission before either is
        /// in the peer map, so the insertion must enforce the per-IP cap again.
        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn inbound_peer_beyond_ip_cap_is_refused_at_insertion() -> Result<()> {
            use crate::tests::shared::globalstate::get_dummy_peer_incoming;

            let network = Network::Main;
            let cli = cli_args::Args {
                max_connections_per_ip: Some(1),
                network,
                ..Default::default()
            };
            let (peer_broadcast_tx, _from_main_rx, to_main_tx, _to_main_rx, _, _, state_lock, hsd) =
                get_test_genesis_setup(0, cli).await?;

            // One peer from the IP is already connected.
            let first: std::net::SocketAddr = "253.4.5.1:28011".parse()?;
            state_lock
                .peers()
                .insert(pseudorandom_peer_id(&first), get_dummy_peer_incoming(first));

            let second: std::net::SocketAddr = "253.4.5.1:28012".parse()?;
            let mut peer_loop_handler = PeerLoopHandler::new(
                to_main_tx.clone(),
                state_lock.clone(),
                pseudorandom_peer_id(&second),
                socketaddr_to_multiaddr(second),
                hsd,
                true,
            );
            let mock = Mock::new(vec![Action::Read(PeerMessage::Bye)]);
            let result = peer_loop_handler
                .run_wrapper(mock, peer_broadcast_tx.subscribe())
                .await;
            assert!(result.is_err(), "second peer from the IP must be refused");
            assert_eq!(1, state_lock.peers().len());

            Ok(())
        }

        /// A peer whose stored standing is bad is refused before it enters
        /// the peer map, unless the operator listed it.
        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn peer_in_bad_standing_is_refused_at_insertion() -> Result<()> {
            let network = Network::Main;
            let address: std::net::SocketAddr = "253.4.5.1:28011".parse()?;
            let (peer_broadcast_tx, _from_main_rx, to_main_tx, _to_main_rx, _, _, state_lock, hsd) =
                get_test_genesis_setup(0, cli_args::Args::default_with_network(network)).await?;
            let mut standing = PeerStanding::new(state_lock.cli().peer_tolerance);
            while !standing.is_bad() {
                let _ =
                    standing.sanction(PeerSanction::Negative(NegativePeerSanction::OversizedBlock));
            }
            state_lock
                .peers()
                .store_standing(address.ip(), standing)
                .await;

            let handler = |state: GlobalStateLock| {
                PeerLoopHandler::new(
                    to_main_tx.clone(),
                    state,
                    pseudorandom_peer_id(&address),
                    socketaddr_to_multiaddr(address),
                    hsd,
                    true,
                )
            };
            let bye = || Mock::new(vec![Action::Read(PeerMessage::Bye)]);
            let refused = handler(state_lock.clone())
                .run_wrapper(bye(), peer_broadcast_tx.subscribe())
                .await;
            assert!(refused.is_err(), "a peer in bad standing must be refused");
            assert_eq!(0, state_lock.peers().len());

            // Listed by the operator, the same peer is admitted.
            let mut listed = state_lock.clone();
            listed
                .set_cli(cli_args::Args {
                    peers: vec![socketaddr_to_multiaddr(address)],
                    ..cli_args::Args::default_with_network(network)
                })
                .await;
            handler(listed)
                .run_wrapper(bye(), peer_broadcast_tx.subscribe())
                .await?;

            Ok(())
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn block_request_batch_simple() {
            // Scenario: Six blocks (including genesis) are known. Peer requests
            // from all possible starting points, and client responds with the
            // correct list of blocks.
            let network = Network::Testnet(42);
            let (
                _peer_broadcast_tx,
                from_main_rx_clone,
                to_main_tx,
                _to_main_rx1,
                _,
                _,
                mut state_lock,
                handshake,
            ) = get_test_genesis_setup(0, cli_args::Args::default_with_network(network))
                .await
                .unwrap();
            let genesis_block: Block = Block::genesis(network);
            let peer_address = get_dummy_socket_address(0);
            let [block_1, block_2, block_3, block_4, block_5] =
                fake_valid_sequence_of_blocks_for_tests(
                    &genesis_block,
                    Timestamp::hours(1),
                    StdRng::seed_from_u64(5550001).random(),
                    network,
                )
                .await;
            let blocks = [
                genesis_block,
                block_1,
                block_2,
                block_3,
                block_4,
                block_5.clone(),
            ];
            for block in blocks.iter().skip(1) {
                state_lock.set_new_tip(block.to_owned()).await.unwrap();
            }

            let mmra = state_lock
                .lock_guard()
                .await
                .chain
                .archival_state()
                .archival_block_mmr
                .ammr()
                .to_accumulator_async()
                .await;
            for i in 0..=4 {
                let expected_response = {
                    let state = state_lock.lock_guard().await;
                    let blocks_for_response = blocks.iter().skip(i + 1).cloned().collect_vec();
                    PeerLoopHandler::anchor_authenticated_block_response(
                        &state,
                        blocks_for_response,
                        &mmra,
                    )
                    .await
                    .unwrap()
                };
                let mock = Mock::new(vec![
                    Action::Read(PeerMessage::BlockRequestBatch(BlockRequestBatch {
                        known_blocks: vec![blocks[i].hash()],
                        max_response_len: 14,
                        anchor: mmra.clone(),
                    })),
                    Action::Write(PeerMessage::BlockResponseBatch(expected_response)),
                    Action::Read(PeerMessage::Bye),
                ]);
                let mut peer_loop_handler = PeerLoopHandler::new(
                    to_main_tx.clone(),
                    state_lock.clone(),
                    pseudorandom_peer_id(&peer_address),
                    socketaddr_to_multiaddr(peer_address),
                    handshake,
                    false,
                );

                peer_loop_handler
                    .run_wrapper(mock, from_main_rx_clone.resubscribe())
                    .await
                    .unwrap();
            }
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn validated_block_request_by_height() {
            // Scenario: Six blocks (including genesis) are known. Peer
            // requests anchor-authenticated versions of each non-genesis block
            // by height, and the client responds with the block along with an
            // MMR authentication path that is valid relative to the request's
            // anchor.
            let network = Network::Testnet(42);
            let (
                _peer_broadcast_tx,
                from_main_rx_clone,
                to_main_tx,
                _to_main_rx1,
                _,
                _,
                mut state_lock,
                handshake,
            ) = get_test_genesis_setup(0, cli_args::Args::default_with_network(network))
                .await
                .unwrap();
            let genesis_block: Block = Block::genesis(network);
            let peer_address = get_dummy_socket_address(0);
            let [block_1, block_2, block_3, block_4, block_5] =
                fake_valid_sequence_of_blocks_for_tests(
                    &genesis_block,
                    Timestamp::hours(1),
                    StdRng::seed_from_u64(5550002).random(),
                    network,
                )
                .await;
            let blocks = [genesis_block, block_1, block_2, block_3, block_4, block_5];
            for block in blocks.iter().skip(1) {
                state_lock.set_new_tip(block.to_owned()).await.unwrap();
            }

            let mut peer_loop_handler = PeerLoopHandler::new(
                to_main_tx.clone(),
                state_lock.clone(),
                pseudorandom_peer_id(&peer_address),
                socketaddr_to_multiaddr(peer_address),
                handshake,
                false,
            );
            let mmra = state_lock
                .lock_guard()
                .await
                .chain
                .archival_state()
                .archival_block_mmr
                .ammr()
                .to_accumulator_async()
                .await;
            for block in blocks.iter().skip(1) {
                let expected_response = {
                    let state = state_lock.lock_guard().await;
                    PeerLoopHandler::anchor_authenticated_block_response(
                        &state,
                        vec![block.clone()],
                        &mmra,
                    )
                    .await
                    .unwrap()
                    .pop()
                    .unwrap()
                };

                // The response's authentication path establishes ancestry
                // relative to the anchor, without access to the parent.
                let (transfer_block, membership_proof) = &expected_response;
                assert!(membership_proof.verify(
                    transfer_block.header.height.into(),
                    block.hash(),
                    &mmra.peaks(),
                    mmra.num_leafs(),
                ));

                let mock = Mock::new(vec![
                    Action::Read(PeerMessage::ValidatedBlockRequestByHeight(
                        ValidatedBlockRequestByHeight {
                            height: block.header().height,
                            anchor: mmra.clone(),
                        },
                    )),
                    Action::Write(PeerMessage::ValidatedBlock(Box::new(expected_response))),
                    Action::Read(PeerMessage::Bye),
                ]);

                peer_loop_handler
                    .run_wrapper(mock, from_main_rx_clone.resubscribe())
                    .await
                    .unwrap();
            }
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn validated_block_request_by_height_with_future_anchor() -> Result<()> {
            // Scenario: The requester's sync anchor lies beyond this node's
            // own chain, e.g. because this node is itself syncing and has
            // already processed the requested block. The block is served with
            // a valid authentication path whenever the requester's anchor
            // does not require a longer path than the own chain provides;
            // otherwise the request is declined, without punishment.
            let network = Network::Testnet(42);
            let (
                _peer_broadcast_tx,
                from_main_rx_clone,
                to_main_tx,
                _to_main_rx1,
                _,
                _,
                mut state_lock,
                handshake,
            ) = get_test_genesis_setup(0, cli_args::Args::default_with_network(network)).await?;
            let genesis_block: Block = Block::genesis(network);
            let peer_address = get_dummy_socket_address(0);
            let mut rng = StdRng::seed_from_u64(5550005);
            let [block_1, block_2, block_3, block_4, block_5] =
                fake_valid_sequence_of_blocks_for_tests(
                    &genesis_block,
                    Timestamp::hours(1),
                    rng.random(),
                    network,
                )
                .await;
            let blocks = [genesis_block, block_1, block_2, block_3, block_4, block_5];
            for block in blocks.iter().skip(1) {
                state_lock.set_new_tip(block.to_owned()).await.unwrap();
            }

            let own_leafs = blocks.iter().map(|block| block.hash()).collect_vec();
            let own_num_leafs = own_leafs.len() as u64;
            let mut anchor_leafs = own_leafs;
            anchor_leafs.push(rng.random());
            let future_anchor = MmrAccumulator::new_from_leafs(anchor_leafs.clone());
            anchor_leafs.push(rng.random());
            let far_future_anchor = MmrAccumulator::new_from_leafs(anchor_leafs);

            let requested_height = BlockHeight::from(3u64);
            let requested_block = &blocks[3];
            let transfer_block = TransferBlock::try_from(requested_block.clone()).unwrap();

            let own_auth_path = state_lock
                .lock_guard()
                .await
                .chain
                .archival_state()
                .archival_block_mmr
                .ammr()
                .prove_membership_async(requested_height.into())
                .await;

            // The one-block-future anchor does not grow the requested block's
            // local subtree, so the own path serves as-is.
            let expected_path = truncate_auth_path(
                &own_auth_path,
                requested_height.into(),
                future_anchor.num_leafs(),
            )
            .unwrap();
            assert!(expected_path.verify(
                requested_height.into(),
                requested_block.hash(),
                &future_anchor.peaks(),
                future_anchor.num_leafs(),
            ));

            // The two-block-future anchor completes a larger subtree
            // (2^3 leafs) and requires a longer path than the own chain can
            // provide.
            assert!(truncate_auth_path(
                &own_auth_path,
                requested_height.into(),
                far_future_anchor.num_leafs(),
            )
            .is_none());
            assert_eq!(8, far_future_anchor.num_leafs());
            assert_eq!(6, own_num_leafs);

            let cases = [
                (
                    future_anchor,
                    PeerMessage::ValidatedBlock(Box::new((transfer_block, expected_path))),
                ),
                (far_future_anchor, PeerMessage::UnableToSatisfyBatchRequest),
            ];
            for (anchor, expected_message) in cases {
                let mock = Mock::new(vec![
                    Action::Read(PeerMessage::ValidatedBlockRequestByHeight(
                        ValidatedBlockRequestByHeight {
                            height: requested_height,
                            anchor,
                        },
                    )),
                    Action::Write(expected_message),
                    Action::Read(PeerMessage::Bye),
                ]);
                let mut peer_loop_handler = PeerLoopHandler::new(
                    to_main_tx.clone(),
                    state_lock.clone(),
                    pseudorandom_peer_id(&peer_address),
                    socketaddr_to_multiaddr(peer_address),
                    handshake,
                    false,
                );

                peer_loop_handler
                    .run_wrapper(mock, from_main_rx_clone.resubscribe())
                    .await?;
            }

            Ok(())
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn validated_block_request_by_height_with_retained_tip_path() -> Result<()> {
            // Scenario: This node is syncing and has already processed blocks
            // beyond what its own block MMR can authenticate against foreign
            // anchors. The sync process has retained the archival tip's
            // authentication path relative to the sync anchor. Requests whose
            // anchors lie within the sync anchor are served by stretching the
            // own path through the retained one; anchors that fork from the
            // sync chain or require even longer paths are declined. So is
            // everything when the retained path pertains to a stale tip.

            /// Build an MMR over the given leafs while tracking the
            /// authentication path of one of the leafs.
            fn tracked_path(leafs: &[Digest], tracked_index: u64) -> MmrMembershipProof {
                let mut mmra = MmrAccumulator::new_from_leafs(vec![]);
                let mut tracked: Option<MmrMembershipProof> = None;
                for (i, leaf) in leafs.iter().enumerate() {
                    if let Some(mp) = &mut tracked {
                        MmrMembershipProof::batch_update_from_append(
                            &mut [mp],
                            &[tracked_index],
                            mmra.num_leafs(),
                            *leaf,
                            &mmra.peaks(),
                        );
                    }
                    let mp = mmra.append(*leaf);
                    if i as u64 == tracked_index {
                        tracked = Some(mp);
                    }
                }

                tracked.unwrap()
            }

            let network = Network::Testnet(42);
            let (
                _peer_broadcast_tx,
                from_main_rx_clone,
                to_main_tx,
                _to_main_rx1,
                _,
                _,
                mut state_lock,
                handshake,
            ) = get_test_genesis_setup(0, cli_args::Args::default_with_network(network)).await?;
            let genesis_block: Block = Block::genesis(network);
            let peer_address = get_dummy_socket_address(0);
            let mut rng = StdRng::seed_from_u64(5550006);
            let [block_1, block_2, block_3, block_4, block_5] =
                fake_valid_sequence_of_blocks_for_tests(
                    &genesis_block,
                    Timestamp::hours(1),
                    rng.random(),
                    network,
                )
                .await;
            let blocks = [genesis_block, block_1, block_2, block_3, block_4, block_5];
            for block in blocks.iter().skip(1) {
                state_lock.set_new_tip(block.to_owned()).await.unwrap();
            }

            // The sync anchor covers the own chain of six blocks plus four
            // blocks yet to be downloaded. The claimed blocks themselves
            // never enter the picture.
            let mut anchor_leafs = blocks.iter().map(|block| block.hash()).collect_vec();
            anchor_leafs.extend((0..4).map(|_| rng.random::<Digest>()));
            let sync_anchor_mmra = MmrAccumulator::new_from_leafs(anchor_leafs.clone());
            let tip_auth_path = tracked_path(&anchor_leafs, 5);
            {
                let mut state = state_lock.lock_guard_mut().await;
                let claimed_pow = state.chain.tip().header().cumulative_proof_of_work;
                let mut claimed_tip_header = *state.chain.tip().header();
                claimed_tip_header.height = BlockHeight::from(9u64);
                let mut sync_anchor = crate::state::networking_state::SyncAnchor::new(
                    claimed_pow,
                    sync_anchor_mmra.clone(),
                    claimed_tip_header,
                    *anchor_leafs.last().unwrap(),
                );
                sync_anchor.tip_auth_path =
                    Some((blocks[5].header().height, tip_auth_path.clone()));
                state.net.sync_anchor = Some(sync_anchor);
            }

            let requested_height = BlockHeight::from(3u64);
            let requested_block = &blocks[3];
            let transfer_block = TransferBlock::try_from(requested_block.clone()).unwrap();

            // The expected authentication paths, derived independently of the
            // code under test. The own block MMR of six leafs provides paths
            // of length 2 for leaf 3; all these anchors require length 3.
            let full_path = tracked_path(&anchor_leafs, 3);
            let path_for = |anchor: &MmrAccumulator| {
                let path = truncate_auth_path(&full_path, 3, anchor.num_leafs()).unwrap();
                assert!(path.verify(
                    3,
                    requested_block.hash(),
                    &anchor.peaks(),
                    anchor.num_leafs(),
                ));
                path
            };

            // A prefix of the sync anchor, the sync anchor itself, and an
            // extension of it that requires no longer paths are all served.
            let prefix_anchor = MmrAccumulator::new_from_leafs(anchor_leafs[..8].to_vec());
            let mut extended_leafs = anchor_leafs.clone();
            extended_leafs.push(rng.random());
            let extension_anchor = MmrAccumulator::new_from_leafs(extended_leafs);

            // An anchor whose chain forks off beyond the own tip fails path
            // verification; an anchor that completes a larger subtree
            // requires paths that even the sync anchor cannot provide. Both
            // are declined.
            let mut forked_leafs = anchor_leafs[..6].to_vec();
            forked_leafs.extend((0..2).map(|_| rng.random::<Digest>()));
            let forked_anchor = MmrAccumulator::new_from_leafs(forked_leafs);
            let mut far_leafs = anchor_leafs.clone();
            far_leafs.extend((0..6).map(|_| rng.random::<Digest>()));
            let far_anchor = MmrAccumulator::new_from_leafs(far_leafs);
            assert_eq!(16, far_anchor.num_leafs());

            let cases = [
                (
                    prefix_anchor.clone(),
                    PeerMessage::ValidatedBlock(Box::new((
                        transfer_block.clone(),
                        path_for(&prefix_anchor),
                    ))),
                ),
                (
                    sync_anchor_mmra.clone(),
                    PeerMessage::ValidatedBlock(Box::new((
                        transfer_block.clone(),
                        path_for(&sync_anchor_mmra),
                    ))),
                ),
                (
                    extension_anchor.clone(),
                    PeerMessage::ValidatedBlock(Box::new((
                        transfer_block,
                        path_for(&extension_anchor),
                    ))),
                ),
                (forked_anchor, PeerMessage::UnableToSatisfyBatchRequest),
                (far_anchor, PeerMessage::UnableToSatisfyBatchRequest),
            ];
            for (anchor, expected_message) in cases {
                let mock = Mock::new(vec![
                    Action::Read(PeerMessage::ValidatedBlockRequestByHeight(
                        ValidatedBlockRequestByHeight {
                            height: requested_height,
                            anchor,
                        },
                    )),
                    Action::Write(expected_message),
                    Action::Read(PeerMessage::Bye),
                ]);
                let mut peer_loop_handler = PeerLoopHandler::new(
                    to_main_tx.clone(),
                    state_lock.clone(),
                    pseudorandom_peer_id(&peer_address),
                    socketaddr_to_multiaddr(peer_address),
                    handshake,
                    false,
                );

                peer_loop_handler
                    .run_wrapper(mock, from_main_rx_clone.resubscribe())
                    .await?;
            }

            // A retained path that no longer pertains to the tip is not used
            // for stretching.
            state_lock
                .lock_guard_mut()
                .await
                .net
                .sync_anchor
                .as_mut()
                .unwrap()
                .tip_auth_path = Some((blocks[4].header().height, tip_auth_path));
            let mock = Mock::new(vec![
                Action::Read(PeerMessage::ValidatedBlockRequestByHeight(
                    ValidatedBlockRequestByHeight {
                        height: requested_height,
                        anchor: prefix_anchor,
                    },
                )),
                Action::Write(PeerMessage::UnableToSatisfyBatchRequest),
                Action::Read(PeerMessage::Bye),
            ]);
            let mut peer_loop_handler = PeerLoopHandler::new(
                to_main_tx.clone(),
                state_lock.clone(),
                pseudorandom_peer_id(&peer_address),
                socketaddr_to_multiaddr(peer_address),
                handshake,
                false,
            );

            peer_loop_handler
                .run_wrapper(mock, from_main_rx_clone.resubscribe())
                .await?;

            Ok(())
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn validated_block_request_by_height_forwards_to_sync_loop_when_syncing() -> Result<()>
        {
            // Scenario: This node is itself syncing and receives a validated
            // block request for a height it does not have in its archival
            // state. The request is forwarded to the sync loop rather than
            // punished: the sync loop may manage the block, and the anchor
            // travels along so that the block can be served with its stored
            // authentication path where possible.
            let network = Network::Testnet(42);
            let (
                _peer_broadcast_tx,
                from_main_rx_clone,
                to_main_tx,
                mut to_main_rx1,
                _,
                _,
                mut state_lock,
                handshake,
            ) = get_test_genesis_setup(0, cli_args::Args::default_with_network(network)).await?;
            let peer_address = get_dummy_socket_address(0);

            // Enter sync mode, towards a claimed chain of eleven blocks. The
            // claimed blocks themselves never enter the picture; the anchor
            // and champion just have to be coherent with each other.
            let mut rng = StdRng::seed_from_u64(5550003);
            let claimed_height = BlockHeight::from(10u64);
            let claimed_block_digests: Vec<Digest> = (0..=u64::from(claimed_height))
                .map(|_| rng.random())
                .collect_vec();
            let anchor = MmrAccumulator::new_from_leafs(claimed_block_digests.clone());
            {
                let mut state = state_lock.lock_guard_mut().await;
                let claimed_pow = state.chain.tip().header().cumulative_proof_of_work;
                let mut claimed_tip_header = *state.chain.tip().header();
                claimed_tip_header.height = claimed_height;
                state.net.sync_anchor = Some(crate::state::networking_state::SyncAnchor::new(
                    claimed_pow,
                    anchor.clone(),
                    claimed_tip_header,
                    *claimed_block_digests.last().unwrap(),
                ));
            }

            // The requested height lies within the anchor, but is not in this
            // node's archival state.
            let requested_height = BlockHeight::from(5u64);

            let mock = Mock::new(vec![
                Action::Read(PeerMessage::ValidatedBlockRequestByHeight(
                    ValidatedBlockRequestByHeight {
                        height: requested_height,
                        anchor: anchor.clone(),
                    },
                )),
                Action::Read(PeerMessage::Bye),
            ]);
            let peer_id = pseudorandom_peer_id(&peer_address);
            let mut peer_loop_handler = PeerLoopHandler::new(
                to_main_tx.clone(),
                state_lock.clone(),
                peer_id,
                socketaddr_to_multiaddr(peer_address),
                handshake,
                false,
            );

            peer_loop_handler
                .run_wrapper(mock, from_main_rx_clone.resubscribe())
                .await?;

            loop {
                match to_main_rx1.try_recv() {
                    Ok(PeerTaskToMain::PeerWantsSyncBlock(sender, height, forwarded_anchor)) => {
                        assert_eq!(peer_id, sender);
                        assert_eq!(requested_height, height);
                        assert_eq!(
                            Some(anchor),
                            forwarded_anchor,
                            "The requester's anchor must be forwarded to the sync loop"
                        );
                        break;
                    }
                    Ok(_) => (),
                    Err(_) => bail!("Expected request to be forwarded to the sync loop"),
                }
            }

            Ok(())
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn sync_block_send_does_not_hold_the_state_guard() -> Result<()> {
            let network = Network::Testnet(42);
            let genesis_block = Block::genesis(network);
            let [block_1, block_2, block_3] = fake_valid_sequence_of_blocks_for_tests(
                &genesis_block,
                Timestamp::hours(1),
                StdRng::seed_from_u64(5550005).random(),
                network,
            )
            .await;
            let anchor = MmrAccumulator::new_from_leafs(vec![
                genesis_block.hash(),
                block_1.hash(),
                block_2.hash(),
            ]);
            let (_peer_broadcast_tx, _, _, _, _, _, mut state_lock, handshake) =
                get_test_genesis_setup(0, cli_args::Args::default_with_network(network)).await?;
            let peer_address = get_dummy_socket_address(0);
            let peer_id = pseudorandom_peer_id(&peer_address);
            {
                let mut state = state_lock.lock_guard_mut().await;
                state.net.sync_anchor = Some(crate::state::networking_state::SyncAnchor::new(
                    block_2.header().cumulative_proof_of_work,
                    anchor,
                    *block_2.header(),
                    block_2.hash(),
                ));
            }

            let (to_main_tx, mut to_main_rx) = mpsc::channel::<PeerTaskToMain>(1);
            to_main_tx.send(PeerTaskToMain::NewPeer(peer_id)).await?;
            let mut peer_loop_handler = PeerLoopHandler::new(
                to_main_tx,
                state_lock.clone(),
                peer_id,
                socketaddr_to_multiaddr(peer_address),
                handshake,
                false,
            );
            let champion = (*block_2.header(), block_2.hash());
            let block_3_hash = block_3.hash();
            let peer_task = tokio::spawn(async move {
                peer_loop_handler
                    .receive_sync_block(Box::new(block_3), champion, None)
                    .await
            });

            // Give the peer task time to verify the block and park in its send.
            // Before the fix the guard then times out, since the parked task
            // held it.
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            let guard = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                state_lock.lock_guard_mut(),
            )
            .await;
            assert!(
                guard.is_ok(),
                "state guard must be free while the send is parked"
            );
            drop(guard);

            assert!(matches!(
                to_main_rx.recv().await,
                Some(PeerTaskToMain::NewPeer(_))
            ));
            assert!(matches!(
                to_main_rx.recv().await,
                Some(PeerTaskToMain::NewSyncTarget(_))
            ));
            peer_task.await??;

            let champion_after = state_lock
                .lock_guard()
                .await
                .net
                .sync_anchor
                .as_ref()
                .unwrap()
                .champion;
            assert_eq!(
                (block_3_hash, BlockHeight::from(3u64)),
                (champion_after.1, champion_after.0.height),
                "champion must move to the successor"
            );

            Ok(())
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn replayed_body_under_a_forged_header_does_not_move_the_champion() -> Result<()> {
            use neptune_primitives::difficulty_control::Difficulty;

            use super::block_proposals::genesis_setup;
            use super::block_proposals::TestSetup;

            let network = Network::Testnet(42);
            let TestSetup {
                peer_broadcast_tx,
                mut peer_loop_handler,
                mut to_main_rx,
                from_main_rx: _,
                peer_state: _,
                to_main_tx,
                genesis_block,
            } = genesis_setup(cli_args::Args::default_with_network(network)).await;
            let [block_1, block_2, block_3] = fake_valid_sequence_of_blocks_for_tests(
                &genesis_block,
                Timestamp::hours(1),
                StdRng::seed_from_u64(5550006).random(),
                network,
            )
            .await;
            let anchor = MmrAccumulator::new_from_leafs(vec![
                genesis_block.hash(),
                block_1.hash(),
                block_2.hash(),
            ]);
            peer_loop_handler
                .global_state_lock
                .lock_guard_mut()
                .await
                .net
                .sync_anchor = Some(crate::state::networking_state::SyncAnchor::new(
                block_2.header().cumulative_proof_of_work,
                anchor,
                *block_2.header(),
                block_2.hash(),
            ));

            // The genuine body and proof of block 3, under a header whose
            // difficulty the parent does not dictate.
            let mut forged = block_3;
            forged.kernel_mut().header.difficulty = Difficulty::new([1, 1, 0, 0, 0]);
            let champion = (*block_2.header(), block_2.hash());
            peer_loop_handler
                .receive_sync_block(Box::new(forged), champion, None)
                .await?;

            assert!(
                to_main_rx.try_recv().is_err(),
                "forged block must not reach the main loop"
            );
            let champion_after = peer_loop_handler
                .global_state_lock
                .lock_guard()
                .await
                .net
                .sync_anchor
                .as_ref()
                .unwrap()
                .champion
                .1;
            assert_eq!(block_2.hash(), champion_after, "champion must not move");
            let latest_punishment =
                peer_loop_handler
                    .global_state_lock
                    .peers()
                    .with_connected(|connected| {
                        connected[&peer_loop_handler.peer_id]
                            .standing()
                            .latest_punishment
                            .map(|(sanction, _)| sanction)
                    });
            assert!(matches!(
                latest_punishment,
                Some(NegativePeerSanction::InvalidBlock(_))
            ));

            drop(to_main_tx);
            drop(peer_broadcast_tx);
            Ok(())
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn plain_blocks_are_ignored_during_sync() -> Result<()> {
            // Scenario: This node is syncing. A peer sends a plain block. If
            // the block extends the sync champion it is accepted, since
            // successors lie beyond the sync anchor and cannot be authenticated
            // against it. Any other plain block from such a peer is ignored,
            // without punishment.
            use neptune_p2p::peer::handshake_data::VersionString;

            let network = Network::Testnet(42);
            let genesis_block = Block::genesis(network);
            let [block_1, block_2, block_3] = fake_valid_sequence_of_blocks_for_tests(
                &genesis_block,
                Timestamp::hours(1),
                StdRng::seed_from_u64(5550004).random(),
                network,
            )
            .await;

            // The sync anchor covers genesis through block 2; block 2 is the
            // champion. Block 1 is a middle block; block 3 extends the
            // champion.
            let anchor = MmrAccumulator::new_from_leafs(vec![
                genesis_block.hash(),
                block_1.hash(),
                block_2.hash(),
            ]);
            let capable_version = VersionString::new_from_str("0.99.0");

            enum Expected {
                Ignored,
                NewSyncTarget,
            }
            let cases = [
                (capable_version, block_1.clone(), Expected::Ignored),
                (capable_version, block_3.clone(), Expected::NewSyncTarget),
            ];
            for (version, sent_block, expected) in cases {
                let (
                    _peer_broadcast_tx,
                    from_main_rx_clone,
                    to_main_tx,
                    mut to_main_rx1,
                    _,
                    _,
                    mut state_lock,
                    mut handshake,
                ) = get_test_genesis_setup(0, cli_args::Args::default_with_network(network))
                    .await?;
                handshake.version = version;
                let peer_address = get_dummy_socket_address(0);

                {
                    let mut state = state_lock.lock_guard_mut().await;
                    state.net.sync_anchor = Some(crate::state::networking_state::SyncAnchor::new(
                        block_2.header().cumulative_proof_of_work,
                        anchor.clone(),
                        *block_2.header(),
                        block_2.hash(),
                    ));
                }

                let mock = Mock::new(vec![
                    Action::Read(PeerMessage::Block(Box::new(
                        sent_block.clone().try_into().unwrap(),
                    ))),
                    Action::Read(PeerMessage::Bye),
                ]);
                let peer_id = pseudorandom_peer_id(&peer_address);
                let mut peer_loop_handler = PeerLoopHandler::new(
                    to_main_tx.clone(),
                    state_lock.clone(),
                    peer_id,
                    socketaddr_to_multiaddr(peer_address),
                    handshake,
                    false,
                );

                peer_loop_handler
                    .run_wrapper(mock, from_main_rx_clone.resubscribe())
                    .await?;
                drop(to_main_tx);

                let mut received_sync_message = None;
                loop {
                    match to_main_rx1.try_recv() {
                        Ok(
                            message @ (PeerTaskToMain::NewSyncBlock(..)
                            | PeerTaskToMain::NewSyncTarget(_)),
                        ) => {
                            received_sync_message = Some(message);
                            break;
                        }
                        Ok(_) => (),
                        Err(_) => break,
                    }
                }

                match expected {
                    Expected::Ignored => {
                        assert!(
                            received_sync_message.is_none(),
                            "Plain non-successor block from a validated-capable peer must be \
                             ignored"
                        );
                        let peer_standing =
                            state_lock.peers().stored_standing(peer_address.ip()).await;
                        assert!(
                            peer_standing.is_none_or(|standing| standing.standing == 0),
                            "Ignoring a plain block must not punish the sender"
                        );
                    }
                    Expected::NewSyncTarget => {
                        assert_eq!(
                            Some(PeerTaskToMain::NewSyncTarget(Box::new(sent_block))),
                            received_sync_message,
                            "Plain champion successor must be accepted"
                        );
                    }
                }
            }

            Ok(())
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn sync_blocks_are_sent_validated_when_authenticated() -> Result<()> {
            // A sync block accompanied by an authentication path is sent as a
            // `ValidatedBlock`; one without is sent as a plain `Block`.
            let network = Network::Testnet(42);
            let (
                _peer_broadcast_tx,
                _from_main_rx,
                to_main_tx,
                _to_main_rx1,
                _,
                _,
                state_lock,
                handshake,
            ) = get_test_genesis_setup(0, cli_args::Args::default_with_network(network)).await?;
            let peer_address = get_dummy_socket_address(0);
            let peer_id = pseudorandom_peer_id(&peer_address);

            let genesis_block = Block::genesis(network);
            let [block_1] = fake_valid_sequence_of_blocks_for_tests(
                &genesis_block,
                Timestamp::hours(1),
                StdRng::seed_from_u64(5550004).random(),
                network,
            )
            .await;
            let transfer_block = TransferBlock::try_from(block_1.clone()).unwrap();
            let auth_path = MmrMembershipProof::new(vec![Digest::default()]);

            let cases = [
                (
                    Some(auth_path.clone()),
                    PeerMessage::ValidatedBlock(Box::new((transfer_block.clone(), auth_path))),
                ),
                (None, PeerMessage::Block(Box::new(transfer_block))),
            ];
            for (sent_auth_path, expected_message) in cases {
                let mut mock = Mock::new(vec![Action::Write(expected_message)]);
                let mut peer_loop_handler = PeerLoopHandler::new(
                    to_main_tx.clone(),
                    state_lock.clone(),
                    peer_id,
                    socketaddr_to_multiaddr(peer_address),
                    handshake,
                    false,
                );
                let mut peer_state = MutablePeerState::new(handshake.tip_header.height);

                peer_loop_handler
                    .handle_main_task_message(
                        MainToPeerTask::SyncBlock {
                            block: Box::new(block_1.clone()),
                            peer_handle: peer_id,
                            auth_path: sent_auth_path,
                        },
                        &mut mock,
                        &mut peer_state,
                    )
                    .await?;
            }

            Ok(())
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn block_request_batch_in_order_test() -> Result<()> {
            // Scenario: A fork began at block 2, node knows two blocks of height 2 and two of height 3.
            // A peer requests a batch of blocks starting from block 1. Ensure that the correct blocks
            // are returned.

            let network = Network::Testnet(42);
            let (
                _peer_broadcast_tx,
                from_main_rx_clone,
                to_main_tx,
                _to_main_rx1,
                _,
                _,
                mut state_lock,
                hsd,
            ) = get_test_genesis_setup(0, cli_args::Args::default_with_network(network)).await?;
            let genesis_block: Block = Block::genesis(network);
            let peer_address = get_dummy_socket_address(0);
            let [block_1, block_2_a, block_3_a] = fake_valid_sequence_of_blocks_for_tests(
                &genesis_block,
                Timestamp::hours(1),
                StdRng::seed_from_u64(5550001).random(),
                network,
            )
            .await;
            let [block_2_b, block_3_b] = fake_valid_sequence_of_blocks_for_tests(
                &block_1,
                Timestamp::hours(1),
                StdRng::seed_from_u64(5550002).random(),
                network,
            )
            .await;
            assert_ne!(block_2_b.hash(), block_2_a.hash());

            state_lock.set_new_tip(block_1.clone()).await?;
            state_lock.set_new_tip(block_2_a.clone()).await?;
            state_lock.set_new_tip(block_2_b.clone()).await?;
            state_lock.set_new_tip(block_3_b.clone()).await?;
            state_lock.set_new_tip(block_3_a.clone()).await?;

            let anchor = state_lock
                .lock_guard()
                .await
                .chain
                .archival_state()
                .archival_block_mmr
                .ammr()
                .to_accumulator_async()
                .await;
            let response_1 = {
                let state_lock = state_lock.lock_guard().await;
                PeerLoopHandler::anchor_authenticated_block_response(
                    &state_lock,
                    vec![block_1.clone(), block_2_a.clone(), block_3_a.clone()],
                    &anchor,
                )
                .await
                .unwrap()
            };

            let mut mock = Mock::new(vec![
                Action::Read(PeerMessage::BlockRequestBatch(BlockRequestBatch {
                    known_blocks: vec![genesis_block.hash()],
                    max_response_len: 14,
                    anchor: anchor.clone(),
                })),
                Action::Write(PeerMessage::BlockResponseBatch(response_1)),
                Action::Read(PeerMessage::Bye),
            ]);

            let mut peer_loop_handler_1 = PeerLoopHandler::with_mocked_time(
                to_main_tx.clone(),
                state_lock.clone(),
                pseudorandom_peer_id(&peer_address),
                socketaddr_to_multiaddr(peer_address),
                hsd,
                false,
                block_3_a.header().timestamp,
            );

            peer_loop_handler_1
                .run_wrapper(mock, from_main_rx_clone.resubscribe())
                .await?;

            // Peer knows block 2_b, verify that canonical chain with 2_a is returned
            let response_2 = {
                let state_lock = state_lock.lock_guard().await;
                PeerLoopHandler::anchor_authenticated_block_response(
                    &state_lock,
                    vec![block_2_a, block_3_a.clone()],
                    &anchor,
                )
                .await
                .unwrap()
            };
            mock = Mock::new(vec![
                Action::Read(PeerMessage::BlockRequestBatch(BlockRequestBatch {
                    known_blocks: vec![block_2_b.hash(), block_1.hash(), genesis_block.hash()],
                    max_response_len: 14,
                    anchor,
                })),
                Action::Write(PeerMessage::BlockResponseBatch(response_2)),
                Action::Read(PeerMessage::Bye),
            ]);

            let mut peer_loop_handler_2 = PeerLoopHandler::with_mocked_time(
                to_main_tx.clone(),
                state_lock.clone(),
                pseudorandom_peer_id(&peer_address),
                socketaddr_to_multiaddr(peer_address),
                hsd,
                false,
                block_3_a.header().timestamp,
            );

            peer_loop_handler_2
                .run_wrapper(mock, from_main_rx_clone)
                .await?;

            Ok(())
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn block_request_batch_out_of_order_test() -> Result<()> {
            // Scenario: A fork began at block 2, node knows two blocks of height 2 and two of height 3.
            // A peer requests a batch of blocks starting from block 1, but the peer supplies their
            // hashes in a wrong order. Ensure that the correct blocks are returned, in the right order.
            // The blocks will be supplied in the correct order but starting from the first digest in
            // the list that is known and canonical.

            let network = Network::Testnet(42);
            let (
                _peer_broadcast_tx,
                from_main_rx_clone,
                to_main_tx,
                _to_main_rx1,
                _,
                _,
                mut state_lock,
                hsd,
            ) = get_test_genesis_setup(0, cli_args::Args::default_with_network(network)).await?;
            let genesis_block = Block::genesis(network);
            let peer_address = get_dummy_socket_address(0);
            let [block_1, block_2_a, block_3_a] = fake_valid_sequence_of_blocks_for_tests(
                &genesis_block,
                Timestamp::hours(1),
                StdRng::seed_from_u64(5550001).random(),
                network,
            )
            .await;
            let [block_2_b, block_3_b] = fake_valid_sequence_of_blocks_for_tests(
                &block_1,
                Timestamp::hours(1),
                StdRng::seed_from_u64(5550002).random(),
                network,
            )
            .await;
            assert_ne!(block_2_a.hash(), block_2_b.hash());

            state_lock.set_new_tip(block_1.clone()).await?;
            state_lock.set_new_tip(block_2_a.clone()).await?;
            state_lock.set_new_tip(block_2_b.clone()).await?;
            state_lock.set_new_tip(block_3_b.clone()).await?;
            state_lock.set_new_tip(block_3_a.clone()).await?;

            // Peer knows block 2_b, verify that canonical chain with 2_a is returned
            let mut expected_anchor = block_3_a.body().block_mmr_accumulator.clone();
            expected_anchor.append(block_3_a.hash());
            let state_anchor = state_lock
                .lock_guard()
                .await
                .chain
                .archival_state()
                .archival_block_mmr
                .ammr()
                .to_accumulator_async()
                .await;
            assert_eq!(
                expected_anchor, state_anchor,
                "Catching assumption about MMRA in tip and in archival state"
            );

            let response = {
                let state_lock = state_lock.lock_guard().await;
                PeerLoopHandler::anchor_authenticated_block_response(
                    &state_lock,
                    vec![block_1.clone(), block_2_a, block_3_a.clone()],
                    &expected_anchor,
                )
                .await
                .unwrap()
            };
            let mock = Mock::new(vec![
                Action::Read(PeerMessage::BlockRequestBatch(BlockRequestBatch {
                    known_blocks: vec![block_2_b.hash(), genesis_block.hash(), block_1.hash()],
                    max_response_len: 14,
                    anchor: expected_anchor,
                })),
                // Since genesis block is the 1st known in the list of known blocks,
                // it's immediate descendent, block_1, is the first one returned.
                Action::Write(PeerMessage::BlockResponseBatch(response)),
                Action::Read(PeerMessage::Bye),
            ]);

            let mut peer_loop_handler_2 = PeerLoopHandler::with_mocked_time(
                to_main_tx.clone(),
                state_lock.clone(),
                pseudorandom_peer_id(&peer_address),
                socketaddr_to_multiaddr(peer_address),
                hsd,
                false,
                block_3_a.header().timestamp,
            );

            peer_loop_handler_2
                .run_wrapper(mock, from_main_rx_clone)
                .await?;

            Ok(())
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn request_unknown_height_doesnt_crash() {
            // Scenario: Only genesis block is known. Peer requests block of height
            // 2.
            let network = Network::Main;
            let (
                _peer_broadcast_tx,
                from_main_rx_clone,
                to_main_tx,
                _to_main_rx1,
                _,
                _,
                state_lock,
                hsd,
            ) = get_test_genesis_setup(0, cli_args::Args::default_with_network(network))
                .await
                .unwrap();
            let peer_address = get_dummy_socket_address(0);
            let mock = Mock::new(vec![
                Action::Read(PeerMessage::BlockRequestByHeight(2.into())),
                Action::Read(PeerMessage::Bye),
            ]);

            let mut peer_loop_handler = PeerLoopHandler::new(
                to_main_tx.clone(),
                state_lock.clone(),
                pseudorandom_peer_id(&peer_address),
                socketaddr_to_multiaddr(peer_address),
                hsd,
                false,
            );

            // This will return error if seen read/write order does not match that of the
            // mocked object.
            peer_loop_handler
                .run_wrapper(mock, from_main_rx_clone)
                .await
                .unwrap();

            // Verify that peer is sanctioned for this nonsense.
            assert!(state_lock
                .peers()
                .stored_standing(peer_address.ip())
                .await
                .unwrap()
                .standing
                .is_negative());
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn find_canonical_chain_when_multiple_blocks_at_same_height_test() -> Result<()> {
            // Scenario: A fork began at block 2, node knows two blocks of height 2 and two of height 3.
            // A peer requests a block at height 2. Verify that the correct block at height 2 is
            // returned.

            let network = Network::Testnet(42);
            let (
                _peer_broadcast_tx,
                from_main_rx_clone,
                to_main_tx,
                _to_main_rx1,
                _,
                _,
                mut state_lock,
                hsd,
            ) = get_test_genesis_setup(0, cli_args::Args::default_with_network(network)).await?;
            let genesis_block = Block::genesis(network);
            let peer_address = get_dummy_socket_address(0);

            let [block_1, block_2_a, block_3_a] = fake_valid_sequence_of_blocks_for_tests(
                &genesis_block,
                Timestamp::hours(1),
                StdRng::seed_from_u64(5550001).random(),
                network,
            )
            .await;
            let [block_2_b, block_3_b] = fake_valid_sequence_of_blocks_for_tests(
                &block_1,
                Timestamp::hours(1),
                StdRng::seed_from_u64(5550002).random(),
                network,
            )
            .await;
            assert_ne!(block_2_a.hash(), block_2_b.hash());

            state_lock.set_new_tip(block_1.clone()).await?;
            state_lock.set_new_tip(block_2_a.clone()).await?;
            state_lock.set_new_tip(block_2_b.clone()).await?;
            state_lock.set_new_tip(block_3_b.clone()).await?;
            state_lock.set_new_tip(block_3_a.clone()).await?;

            let mock = Mock::new(vec![
                Action::Read(PeerMessage::BlockRequestByHeight(2.into())),
                Action::Write(PeerMessage::Block(Box::new(block_2_a.try_into().unwrap()))),
                Action::Read(PeerMessage::BlockRequestByHeight(3.into())),
                Action::Write(PeerMessage::Block(Box::new(
                    block_3_a.clone().try_into().unwrap(),
                ))),
                Action::Read(PeerMessage::Bye),
            ]);

            let mut peer_loop_handler = PeerLoopHandler::with_mocked_time(
                to_main_tx.clone(),
                state_lock.clone(),
                pseudorandom_peer_id(&peer_address),
                socketaddr_to_multiaddr(peer_address),
                hsd,
                false,
                block_3_a.header().timestamp,
            );

            // This will return error if seen read/write order does not match that of the
            // mocked object.
            peer_loop_handler
                .run_wrapper(mock, from_main_rx_clone)
                .await?;

            Ok(())
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn receival_of_block_notification_height_1() {
            // Scenario: client only knows genesis block. Then receives block
            // notification of height 1. Must request block 1.
            let network = Network::Testnet(42);
            let mut rng = StdRng::seed_from_u64(5552401);
            let (
                _peer_broadcast_tx,
                from_main_rx_clone,
                to_main_tx,
                to_main_rx1,
                _,
                _,
                state_lock,
                hsd,
            ) = get_test_genesis_setup(0, cli_args::Args::default_with_network(network))
                .await
                .unwrap();
            // Peers of this version announce blocks without proof of work.
            let hsd = HandshakeData {
                version: VersionString::new_from_str("0.19.0"),
                ..hsd
            };
            let block_1 = fake_valid_block_for_tests(&state_lock, rng.random()).await;
            let notification_height1 = (&block_1).into();
            let mock = Mock::new(vec![
                Action::Read(PeerMessage::BlockNotification(notification_height1)),
                Action::Write(PeerMessage::BlockRequestByHeight(1u64.into())),
                Action::Read(PeerMessage::Bye),
            ]);

            let peer_address = get_dummy_socket_address(0);
            let mut peer_loop_handler = PeerLoopHandler::with_mocked_time(
                to_main_tx.clone(),
                state_lock.clone(),
                pseudorandom_peer_id(&peer_address),
                socketaddr_to_multiaddr(peer_address),
                hsd,
                false,
                block_1.header().timestamp,
            );
            peer_loop_handler
                .run_wrapper(mock, from_main_rx_clone)
                .await
                .unwrap();

            drop(to_main_rx1);
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn receive_block_request_by_height_block_7() {
            // Scenario: client only knows blocks up to height 7. Then receives block-
            // request-by-height for height 7. Must respond with block 7.
            let network = Network::Testnet(42);
            let mut rng = StdRng::seed_from_u64(5552401);
            let (
                _peer_broadcast_tx,
                from_main_rx_clone,
                to_main_tx,
                to_main_rx1,
                _,
                _,
                mut state_lock,
                hsd,
            ) = get_test_genesis_setup(0, cli_args::Args::default_with_network(network))
                .await
                .unwrap();
            let genesis_block = Block::genesis(network);
            let blocks: [Block; 7] = fake_valid_sequence_of_blocks_for_tests(
                &genesis_block,
                Timestamp::hours(1),
                rng.random(),
                network,
            )
            .await;
            let block7 = blocks.last().unwrap().to_owned();
            let tip_height: u64 = block7.header().height.into();
            assert_eq!(7, tip_height);

            for block in &blocks {
                state_lock.set_new_tip(block.to_owned()).await.unwrap();
            }

            let block7_response = PeerMessage::Block(Box::new(block7.try_into().unwrap()));
            let mock = Mock::new(vec![
                Action::Read(PeerMessage::BlockRequestByHeight(7u64.into())),
                Action::Write(block7_response),
                Action::Read(PeerMessage::Bye),
            ]);

            let peer_address = get_dummy_socket_address(0);
            let mut peer_loop_handler = PeerLoopHandler::new(
                to_main_tx.clone(),
                state_lock.clone(),
                pseudorandom_peer_id(&peer_address),
                socketaddr_to_multiaddr(peer_address),
                hsd,
                false,
            );
            peer_loop_handler
                .run_wrapper(mock, from_main_rx_clone)
                .await
                .unwrap();

            drop(to_main_rx1);
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn test_peer_loop_receival_of_first_block() -> Result<()> {
            // Scenario: client only knows genesis block. Then receives block 1.

            let network = Network::Testnet(42);
            let mut rng = StdRng::seed_from_u64(5550001);
            let (
                _peer_broadcast_tx,
                from_main_rx_clone,
                to_main_tx,
                mut to_main_rx1,
                _,
                _,
                state_lock,
                hsd,
            ) = get_test_genesis_setup(0, cli_args::Args::default_with_network(network)).await?;
            let peer_address = get_dummy_socket_address(0);

            let block_1 = fake_valid_block_for_tests(&state_lock, rng.random()).await;
            let mock = Mock::new(vec![
                Action::Read(PeerMessage::Block(Box::new(
                    block_1.clone().try_into().unwrap(),
                ))),
                Action::Read(PeerMessage::Bye),
            ]);

            let mut peer_loop_handler = PeerLoopHandler::with_mocked_time(
                to_main_tx.clone(),
                state_lock.clone(),
                pseudorandom_peer_id(&peer_address),
                socketaddr_to_multiaddr(peer_address),
                hsd,
                false,
                block_1.header().timestamp,
            );
            peer_loop_handler
                .run_wrapper(mock, from_main_rx_clone)
                .await?;

            // Verify that a block was sent to `main_loop`
            match to_main_rx1.recv().await {
                Some(PeerTaskToMain::NewBlocks(_block)) => (),
                _ => bail!("Did not find msg sent to main task"),
            };

            if !state_lock.peers().is_empty() {
                bail!("peer map must be empty after closing connection gracefully");
            }

            Ok(())
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn test_peer_loop_receival_of_second_block_no_blocks_in_db() -> Result<()> {
            // In this scenario, the client only knows the genesis block (block 0) and then
            // receives block 2, meaning that block 1 will have to be requested.

            let network = Network::Testnet(42);
            let (
                _peer_broadcast_tx,
                from_main_rx_clone,
                to_main_tx,
                mut to_main_rx1,
                _,
                _,
                state_lock,
                hsd,
            ) = get_test_genesis_setup(0, cli_args::Args::default_with_network(network)).await?;
            let peer_address = get_dummy_socket_address(0);
            let genesis_block: Block = state_lock
                .lock_guard()
                .await
                .chain
                .archival_state()
                .get_tip()
                .await;
            let [block_1, block_2] = fake_valid_sequence_of_blocks_for_tests(
                &genesis_block,
                Timestamp::hours(1),
                StdRng::seed_from_u64(5550001).random(),
                network,
            )
            .await;

            let mock = Mock::new(vec![
                Action::Read(PeerMessage::Block(Box::new(
                    block_2.clone().try_into().unwrap(),
                ))),
                Action::Write(PeerMessage::BlockRequestByHash(block_1.hash())),
                Action::Read(PeerMessage::Block(Box::new(
                    block_1.clone().try_into().unwrap(),
                ))),
                Action::Read(PeerMessage::Bye),
            ]);

            let mut peer_loop_handler = PeerLoopHandler::with_mocked_time(
                to_main_tx.clone(),
                state_lock.clone(),
                pseudorandom_peer_id(&peer_address),
                socketaddr_to_multiaddr(peer_address),
                hsd,
                true,
                block_2.header().timestamp,
            );
            peer_loop_handler
                .run_wrapper(mock, from_main_rx_clone)
                .await?;

            match to_main_rx1.recv().await {
                Some(PeerTaskToMain::NewBlocks(blocks)) => {
                    if blocks[0].hash() != block_1.hash() {
                        bail!("1st received block by main loop must be block 1");
                    }
                    if blocks[1].hash() != block_2.hash() {
                        bail!("2nd received block by main loop must be block 2");
                    }
                }
                _ => bail!("Did not find msg sent to main task 1"),
            };

            if !state_lock.peers().is_empty() {
                bail!("peer map must be empty after closing connection gracefully");
            }

            Ok(())
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn prevent_ram_exhaustion_test() -> Result<()> {
            // In this scenario the peer sends more blocks than the client allows to store in the
            // fork-reconciliation field. This should result in abandonment of the fork-reconciliation
            // process as the alternative is that the program will crash because it runs out of RAM.

            let network = Network::Testnet(42);
            let mut rng = StdRng::seed_from_u64(5550001);
            let (
                _peer_broadcast_tx,
                from_main_rx_clone,
                to_main_tx,
                mut to_main_rx1,
                _,
                _,
                mut state_lock,
                _hsd,
            ) = get_test_genesis_setup(1, cli_args::Args::default_with_network(network)).await?;
            let genesis_block = Block::genesis(network);

            // Restrict max number of blocks held in memory to 2.
            let mut cli = state_lock.cli().clone();
            cli.sync_mode_threshold = 2;
            state_lock.set_cli(cli).await;

            let (hsd1, peer_address1) = get_dummy_peer_connection_data_genesis(network, 1);
            let [block_1, _block_2, block_3, block_4] = fake_valid_sequence_of_blocks_for_tests(
                &genesis_block,
                Timestamp::hours(1),
                rng.random(),
                network,
            )
            .await;
            state_lock.set_new_tip(block_1.clone()).await?;

            let mock = Mock::new(vec![
                Action::Read(PeerMessage::Block(Box::new(
                    block_4.clone().try_into().unwrap(),
                ))),
                Action::Write(PeerMessage::BlockRequestByHash(block_3.hash())),
                Action::Read(PeerMessage::Block(Box::new(
                    block_3.clone().try_into().unwrap(),
                ))),
                Action::Read(PeerMessage::Bye),
            ]);

            let mut peer_loop_handler = PeerLoopHandler::with_mocked_time(
                to_main_tx.clone(),
                state_lock.clone(),
                pseudorandom_peer_id(&peer_address1),
                socketaddr_to_multiaddr(peer_address1),
                hsd1,
                true,
                block_4.header().timestamp,
            );
            peer_loop_handler
                .run_wrapper(mock, from_main_rx_clone)
                .await?;

            // Verify that no block is sent to main loop.
            match to_main_rx1.try_recv() {
            Err(tokio::sync::mpsc::error::TryRecvError::Empty) => (),
            _ => bail!("Peer must not handle more fork-reconciliation blocks than specified in CLI arguments"),
        };
            drop(to_main_tx);

            // Verify that peer is sanctioned for failed fork reconciliation attempt
            assert!(state_lock
                .peers()
                .stored_standing(peer_address1.ip())
                .await
                .unwrap()
                .standing
                .is_negative());

            Ok(())
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn test_peer_loop_receival_of_fourth_block_one_block_in_db() {
            // In this scenario, the client know the genesis block (block 0) and block 1, it
            // then receives block 4, meaning that block 3 and 2 will have to be requested.

            let network = Network::Testnet(42);
            let (
                _peer_broadcast_tx,
                from_main_rx_clone,
                to_main_tx,
                mut to_main_rx1,
                _,
                _,
                mut state_lock,
                hsd,
            ) = get_test_genesis_setup(0, cli_args::Args::default_with_network(network))
                .await
                .unwrap();
            let peer_address: SocketAddr = get_dummy_socket_address(0);
            let genesis_block = Block::genesis(network);
            let [block_1, block_2, block_3, block_4] = fake_valid_sequence_of_blocks_for_tests(
                &genesis_block,
                Timestamp::hours(1),
                StdRng::seed_from_u64(5550001).random(),
                network,
            )
            .await;
            state_lock.set_new_tip(block_1.clone()).await.unwrap();

            let mock = Mock::new(vec![
                Action::Read(PeerMessage::Block(Box::new(
                    block_4.clone().try_into().unwrap(),
                ))),
                Action::Write(PeerMessage::BlockRequestByHash(block_3.hash())),
                Action::Read(PeerMessage::Block(Box::new(
                    block_3.clone().try_into().unwrap(),
                ))),
                Action::Write(PeerMessage::BlockRequestByHash(block_2.hash())),
                Action::Read(PeerMessage::Block(Box::new(
                    block_2.clone().try_into().unwrap(),
                ))),
                Action::Read(PeerMessage::Bye),
            ]);

            let mut peer_loop_handler = PeerLoopHandler::with_mocked_time(
                to_main_tx.clone(),
                state_lock.clone(),
                pseudorandom_peer_id(&peer_address),
                socketaddr_to_multiaddr(peer_address),
                hsd,
                true,
                block_4.header().timestamp,
            );
            peer_loop_handler
                .run_wrapper(mock, from_main_rx_clone)
                .await
                .unwrap();

            let Some(PeerTaskToMain::NewBlocks(blocks)) = to_main_rx1.recv().await else {
                panic!("Did not find msg sent to main task");
            };
            assert_eq!(blocks[0].hash(), block_2.hash());
            assert_eq!(blocks[1].hash(), block_3.hash());
            assert_eq!(blocks[2].hash(), block_4.hash());

            assert!(
                state_lock.peers().is_empty(),
                "peer map must be empty after closing connection gracefully"
            );
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn test_peer_loop_receival_of_third_block_no_blocks_in_db() -> Result<()> {
            // In this scenario, the client only knows the genesis block (block 0) and then
            // receives block 3, meaning that block 2 and 1 will have to be requested.

            let network = Network::Testnet(42);
            let (
                _peer_broadcast_tx,
                from_main_rx_clone,
                to_main_tx,
                mut to_main_rx1,
                _,
                _,
                state_lock,
                hsd,
            ) = get_test_genesis_setup(0, cli_args::Args::default_with_network(network)).await?;
            let peer_address = get_dummy_socket_address(0);
            let genesis_block = Block::genesis(network);

            let [block_1, block_2, block_3] = fake_valid_sequence_of_blocks_for_tests(
                &genesis_block,
                Timestamp::hours(1),
                StdRng::seed_from_u64(5550001).random(),
                network,
            )
            .await;

            let mock = Mock::new(vec![
                Action::Read(PeerMessage::Block(Box::new(
                    block_3.clone().try_into().unwrap(),
                ))),
                Action::Write(PeerMessage::BlockRequestByHash(block_2.hash())),
                Action::Read(PeerMessage::Block(Box::new(
                    block_2.clone().try_into().unwrap(),
                ))),
                Action::Write(PeerMessage::BlockRequestByHash(block_1.hash())),
                Action::Read(PeerMessage::Block(Box::new(
                    block_1.clone().try_into().unwrap(),
                ))),
                Action::Read(PeerMessage::Bye),
            ]);

            let mut peer_loop_handler = PeerLoopHandler::with_mocked_time(
                to_main_tx.clone(),
                state_lock.clone(),
                pseudorandom_peer_id(&peer_address),
                socketaddr_to_multiaddr(peer_address),
                hsd,
                true,
                block_3.header().timestamp,
            );
            peer_loop_handler
                .run_wrapper(mock, from_main_rx_clone)
                .await?;

            match to_main_rx1.recv().await {
                Some(PeerTaskToMain::NewBlocks(blocks)) => {
                    if blocks[0].hash() != block_1.hash() {
                        bail!("1st received block by main loop must be block 1");
                    }
                    if blocks[1].hash() != block_2.hash() {
                        bail!("2nd received block by main loop must be block 2");
                    }
                    if blocks[2].hash() != block_3.hash() {
                        bail!("3rd received block by main loop must be block 3");
                    }
                }
                _ => bail!("Did not find msg sent to main task"),
            };

            if !state_lock.peers().is_empty() {
                bail!("peer map must be empty after closing connection gracefully");
            }

            Ok(())
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn successor_without_proof_of_work_is_refused_before_verification() -> Result<()> {
            use neptune_primitives::difficulty_control::Difficulty;

            let network = Network::Testnet(42);
            let (
                _peer_broadcast_tx,
                from_main_rx_clone,
                to_main_tx,
                mut to_main_rx1,
                _,
                _,
                mut state_lock,
                hsd,
            ) = get_test_genesis_setup(0, cli_args::Args::default_with_network(network)).await?;
            let peer_socket_address: SocketAddr = get_dummy_socket_address(0);
            let genesis_block: Block = state_lock
                .lock_guard()
                .await
                .chain
                .archival_state()
                .get_tip()
                .await;
            let [block_1, block_2, block_3, block_4] = fake_valid_sequence_of_blocks_for_tests(
                &genesis_block,
                Timestamp::hours(1),
                StdRng::seed_from_u64(5550001).random(),
                network,
            )
            .await;
            state_lock.set_new_tip(block_1.clone()).await?;
            state_lock.set_new_tip(block_2.clone()).await?;

            let mut no_pow_successor = block_4.clone();
            no_pow_successor.set_difficulty_related_fields(
                block_4.header().timestamp,
                Difficulty::MAXIMUM,
                None,
            );

            let mock = Mock::new(vec![
                Action::Read(PeerMessage::Block(Box::new(
                    no_pow_successor.clone().try_into().unwrap(),
                ))),
                Action::Write(PeerMessage::BlockRequestByHash(block_3.hash())),
                Action::Read(PeerMessage::Block(Box::new(
                    block_3.clone().try_into().unwrap(),
                ))),
                Action::Read(PeerMessage::Bye),
            ]);
            let mut peer_loop_handler = PeerLoopHandler::with_mocked_time(
                to_main_tx.clone(),
                state_lock.clone(),
                pseudorandom_peer_id(&peer_socket_address),
                socketaddr_to_multiaddr(peer_socket_address),
                hsd,
                false,
                block_4.header().timestamp,
            );
            peer_loop_handler
                .run_wrapper(mock, from_main_rx_clone)
                .await?;

            assert_eq!(Err(TryRecvError::Empty), to_main_rx1.try_recv());
            let latest_sanction = state_lock
                .peers()
                .stored_standing(peer_socket_address.ip())
                .await
                .unwrap();
            assert_eq!(
                NegativePeerSanction::InvalidBlock((
                    no_pow_successor.header().height,
                    no_pow_successor.hash()
                )),
                latest_sanction.latest_punishment.unwrap().0
            );

            Ok(())
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn invalid_successor_with_proof_of_work_is_sanctioned_as_invalid_block() -> Result<()>
        {
            let network = Network::Testnet(42);
            let (
                _peer_broadcast_tx,
                from_main_rx_clone,
                to_main_tx,
                mut to_main_rx1,
                _,
                _,
                mut state_lock,
                hsd,
            ) = get_test_genesis_setup(0, cli_args::Args::default_with_network(network)).await?;
            let peer_socket_address: SocketAddr = get_dummy_socket_address(0);
            let genesis_block: Block = state_lock
                .lock_guard()
                .await
                .chain
                .archival_state()
                .get_tip()
                .await;
            let [block_1, block_2, block_3, block_4] = fake_valid_sequence_of_blocks_for_tests(
                &genesis_block,
                Timestamp::hours(1),
                StdRng::seed_from_u64(5550001).random(),
                network,
            )
            .await;
            state_lock.set_new_tip(block_1.clone()).await?;
            state_lock.set_new_tip(block_2.clone()).await?;

            let mut invalid_successor = block_4.clone();
            invalid_successor.set_difficulty_related_fields(
                block_4.header().timestamp,
                block_4.header().difficulty,
                Some(block_4.header().cumulative_proof_of_work + block_4.header().difficulty),
            );
            invalid_successor.satisfy_pow(
                block_3.header().difficulty,
                ConsensusRuleSet::infer_from(network, block_4.header().height),
            );
            assert!(invalid_successor.has_proof_of_work(network, block_3.header()));

            let mock = Mock::new(vec![
                Action::Read(PeerMessage::Block(Box::new(
                    invalid_successor.clone().try_into().unwrap(),
                ))),
                Action::Write(PeerMessage::BlockRequestByHash(block_3.hash())),
                Action::Read(PeerMessage::Block(Box::new(
                    block_3.clone().try_into().unwrap(),
                ))),
                Action::Read(PeerMessage::Bye),
            ]);
            let mut peer_loop_handler = PeerLoopHandler::with_mocked_time(
                to_main_tx.clone(),
                state_lock.clone(),
                pseudorandom_peer_id(&peer_socket_address),
                socketaddr_to_multiaddr(peer_socket_address),
                hsd,
                false,
                block_4.header().timestamp,
            );
            peer_loop_handler
                .run_wrapper(mock, from_main_rx_clone)
                .await?;

            assert_eq!(Err(TryRecvError::Empty), to_main_rx1.try_recv());
            let latest_sanction = state_lock
                .peers()
                .stored_standing(peer_socket_address.ip())
                .await
                .unwrap();
            assert_eq!(
                NegativePeerSanction::InvalidBlock((
                    invalid_successor.header().height,
                    invalid_successor.hash()
                )),
                latest_sanction.latest_punishment.unwrap().0
            );

            Ok(())
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn test_block_reconciliation_interrupted_by_block_notification() -> Result<()> {
            // In this scenario, the client know the genesis block (block 0) and block 1, it
            // then receives block 4, meaning that block 3, 2, and 1 will have to be requested.
            // But the requests are interrupted by the peer sending another message: a new block
            // notification.

            let network = Network::Testnet(42);
            let (
                _peer_broadcast_tx,
                from_main_rx_clone,
                to_main_tx,
                mut to_main_rx1,
                _,
                _,
                mut state_lock,
                hsd,
            ) = get_test_genesis_setup(0, cli_args::Args::default_with_network(network)).await?;
            // Peers of this version announce blocks without proof of work.
            let hsd = HandshakeData {
                version: VersionString::new_from_str("0.19.0"),
                ..hsd
            };
            let peer_socket_address: SocketAddr = get_dummy_socket_address(0);
            let genesis_block: Block = state_lock
                .lock_guard()
                .await
                .chain
                .archival_state()
                .get_tip()
                .await;

            let [block_1, block_2, block_3, block_4, block_5] =
                fake_valid_sequence_of_blocks_for_tests(
                    &genesis_block,
                    Timestamp::hours(1),
                    StdRng::seed_from_u64(5550001).random(),
                    network,
                )
                .await;
            state_lock.set_new_tip(block_1.clone()).await?;

            let mock = Mock::new(vec![
                Action::Read(PeerMessage::Block(Box::new(
                    block_4.clone().try_into().unwrap(),
                ))),
                Action::Write(PeerMessage::BlockRequestByHash(block_3.hash())),
                Action::Read(PeerMessage::Block(Box::new(
                    block_3.clone().try_into().unwrap(),
                ))),
                Action::Write(PeerMessage::BlockRequestByHash(block_2.hash())),
                //
                // Now make the interruption of the block reconciliation process
                Action::Read(PeerMessage::BlockNotification((&block_5).into())),
                //
                // Complete the block reconciliation process by requesting the last block
                // in this process, to get back to a mutually known block.
                Action::Read(PeerMessage::Block(Box::new(
                    block_2.clone().try_into().unwrap(),
                ))),
                //
                // Then anticipate the request of the block that was announced
                // in the interruption.
                // Note that we cannot anticipate the response, as only the main
                // task writes to the database. And the database needs to be updated
                // for the handling of block 5 to be done correctly.
                Action::Write(PeerMessage::BlockRequestByHeight(
                    block_5.kernel.header.height,
                )),
                Action::Read(PeerMessage::Bye),
            ]);

            let mut peer_loop_handler = PeerLoopHandler::with_mocked_time(
                to_main_tx.clone(),
                state_lock.clone(),
                pseudorandom_peer_id(&peer_socket_address),
                socketaddr_to_multiaddr(peer_socket_address),
                hsd,
                false,
                block_5.header().timestamp,
            );
            peer_loop_handler
                .run_wrapper(mock, from_main_rx_clone)
                .await?;

            match to_main_rx1.recv().await {
                Some(PeerTaskToMain::NewBlocks(blocks)) => {
                    if blocks[0].hash() != block_2.hash() {
                        bail!("1st received block by main loop must be block 1");
                    }
                    if blocks[1].hash() != block_3.hash() {
                        bail!("2nd received block by main loop must be block 2");
                    }
                    if blocks[2].hash() != block_4.hash() {
                        bail!("3rd received block by main loop must be block 3");
                    }
                }
                _ => bail!("Did not find msg sent to main task"),
            };

            if !state_lock.peers().is_empty() {
                bail!("peer map must be empty after closing connection gracefully");
            }

            Ok(())
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn test_block_reconciliation_interrupted_by_peer_list_request() -> Result<()> {
            // In this scenario, the client knows the genesis block (block 0) and block 1, it
            // then receives block 4, meaning that block 3, 2, and 1 will have to be requested.
            // But the requests are interrupted by the peer sending another message: a request
            // for a list of peers.

            let network = Network::Testnet(42);
            let (
                _peer_broadcast_tx,
                from_main_rx_clone,
                to_main_tx,
                mut to_main_rx1,
                _,
                _,
                mut state_lock,
                _hsd,
            ) = get_test_genesis_setup(1, cli_args::Args::default_with_network(network)).await?;
            let genesis_block = Block::genesis(network);
            let peer_infos: Vec<PeerInfo> = state_lock
                .peers()
                .snapshot()
                .into_values()
                .collect::<Vec<_>>();

            let [block_1, block_2, block_3, block_4] = fake_valid_sequence_of_blocks_for_tests(
                &genesis_block,
                Timestamp::hours(1),
                StdRng::seed_from_u64(5550001).random(),
                network,
            )
            .await;
            state_lock.set_new_tip(block_1.clone()).await?;

            let (hsd_1, sa_1) = get_dummy_peer_connection_data_genesis(network, 1);
            let mut expected_peer_list_resp = vec![
                (
                    multiaddr_to_socketaddr(&peer_infos[0].listen_address().unwrap()).unwrap(),
                    peer_infos[0].instance_id(),
                ),
                (sa_1, hsd_1.instance_id),
            ];
            expected_peer_list_resp.sort_by_cached_key(|x| x.0);
            let mock = Mock::new(vec![
                Action::Read(PeerMessage::Block(Box::new(
                    block_4.clone().try_into().unwrap(),
                ))),
                Action::Write(PeerMessage::BlockRequestByHash(block_3.hash())),
                Action::Read(PeerMessage::Block(Box::new(
                    block_3.clone().try_into().unwrap(),
                ))),
                Action::Write(PeerMessage::BlockRequestByHash(block_2.hash())),
                //
                // Now make the interruption of the block reconciliation process
                Action::Read(PeerMessage::PeerListRequest),
                //
                // Answer the request for a peer list
                Action::Write(PeerMessage::PeerListResponse(expected_peer_list_resp)),
                //
                // Complete the block reconciliation process by requesting the last block
                // in this process, to get back to a mutually known block.
                Action::Read(PeerMessage::Block(Box::new(
                    block_2.clone().try_into().unwrap(),
                ))),
                Action::Read(PeerMessage::Bye),
            ]);

            let mut peer_loop_handler = PeerLoopHandler::with_mocked_time(
                to_main_tx,
                state_lock.clone(),
                pseudorandom_peer_id(&sa_1),
                socketaddr_to_multiaddr(sa_1),
                hsd_1,
                true,
                block_4.header().timestamp,
            );
            peer_loop_handler
                .run_wrapper(mock, from_main_rx_clone)
                .await?;

            // Verify that blocks are sent to `main_loop` in expected ordering
            match to_main_rx1.recv().await {
                Some(PeerTaskToMain::NewBlocks(blocks)) => {
                    if blocks[0].hash() != block_2.hash() {
                        bail!("1st received block by main loop must be block 1");
                    }
                    if blocks[1].hash() != block_3.hash() {
                        bail!("2nd received block by main loop must be block 2");
                    }
                    if blocks[2].hash() != block_4.hash() {
                        bail!("3rd received block by main loop must be block 3");
                    }
                }
                _ => bail!("Did not find msg sent to main task"),
            };

            assert_eq!(
                1,
                state_lock.peers().len(),
                "One peer must remain in peer list after peer_1 closed gracefully"
            );

            Ok(())
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn tip_and_proposal_requests_count_against_the_budget() {
            use super::block_proposals::genesis_setup;
            use super::block_proposals::TestSetup;
            use crate::state::mining::block_proposal::BlockProposal;

            let cli = cli_args::Args {
                max_blocks_served_per_minute: 1,
                ..cli_args::Args::default_with_network(Network::Testnet(42))
            };
            let TestSetup {
                peer_broadcast_tx,
                mut peer_loop_handler,
                to_main_rx: _,
                from_main_rx,
                mut peer_state,
                to_main_tx,
                genesis_block,
            } = genesis_setup(cli).await;
            let [block1, block2] = fake_valid_sequence_of_blocks_for_tests(
                &genesis_block,
                Timestamp::hours(1),
                StdRng::seed_from_u64(5550003).random(),
                Network::Testnet(42),
            )
            .await;
            peer_loop_handler
                .global_state_lock
                .set_new_tip(block1.clone())
                .await
                .unwrap();
            peer_loop_handler
                .global_state_lock
                .set_new_tip(block2.clone())
                .await
                .unwrap();
            peer_loop_handler
                .global_state_lock
                .lock_guard_mut()
                .await
                .mining_state
                .block_proposal = BlockProposal::ForeignComposition(block2.clone());
            let now = peer_loop_handler.now();
            let latest_punishment = |handler: &PeerLoopHandler| {
                handler
                    .global_state_lock
                    .peers()
                    .with_connected(|connected| {
                        connected[&handler.peer_id]
                            .standing()
                            .latest_punishment
                            .map(|(sanction, _)| sanction)
                    })
            };

            let tip_response =
                PeerMessage::TipWithParentAccumulator(Box::new(BlockWithParentAccumulator {
                    block: block2.clone().try_into().unwrap(),
                    parent_accumulator: block1.mutator_set_accumulator_after().unwrap(),
                }));
            let proposal_request = PeerMessage::BlockProposalRequest(BlockProposalRequest::new(
                block2.body().mast_hash(),
            ));
            let proposal_response = PeerMessage::BlockProposal(Box::new(block2.clone()));
            let exchanges = [
                (PeerMessage::TipWithParentAccumulatorRequest, tip_response),
                (proposal_request, proposal_response),
            ];
            for (request, response) in exchanges {
                // Each window serves one, and refuses the second.
                peer_loop_handler.mock_now = Some(now + Timestamp::minutes(1));
                let mock = Mock::new(vec![
                    Action::Read(request.clone()),
                    Action::Write(response),
                    Action::Read(request),
                    Action::Read(PeerMessage::Bye),
                ]);
                peer_loop_handler
                    .run(mock, from_main_rx.resubscribe(), &mut peer_state)
                    .await
                    .unwrap();
                assert_eq!(
                    Some(NegativePeerSanction::ExcessiveBlockRequests),
                    latest_punishment(&peer_loop_handler),
                );
            }

            drop(to_main_tx);
            drop(peer_broadcast_tx);
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn block_requests_beyond_the_budget_are_punished() {
            use super::block_proposals::genesis_setup;
            use super::block_proposals::TestSetup;

            let TestSetup {
                peer_broadcast_tx,
                mut peer_loop_handler,
                to_main_rx: _,
                from_main_rx,
                mut peer_state,
                to_main_tx,
                genesis_block: _,
            } = genesis_setup(cli_args::Args::default_with_network(Network::Testnet(42))).await;
            let block = fake_valid_block_for_tests(
                &peer_loop_handler.global_state_lock,
                StdRng::seed_from_u64(5550003).random(),
            )
            .await;
            peer_loop_handler
                .global_state_lock
                .set_new_tip(block.clone())
                .await
                .unwrap();
            let now = peer_loop_handler.now();
            peer_loop_handler.mock_now = Some(now);
            let latest_punishment = |handler: &PeerLoopHandler| {
                handler
                    .global_state_lock
                    .peers()
                    .with_connected(|connected| {
                        connected[&handler.peer_id]
                            .standing()
                            .latest_punishment
                            .map(|(sanction, _)| sanction)
                    })
            };

            let request = || Action::Read(PeerMessage::BlockRequestByHash(block.hash()));
            let served = || {
                Action::Write(PeerMessage::Block(Box::new(
                    block.clone().try_into().unwrap(),
                )))
            };
            let mut actions = vec![];
            let budget = peer_loop_handler
                .global_state_lock
                .cli()
                .max_blocks_served_per_minute;
            for _ in 0..budget {
                actions.push(request());
                actions.push(served());
            }
            actions.push(request());
            actions.push(Action::Read(PeerMessage::Bye));
            peer_loop_handler
                .run(
                    Mock::new(actions),
                    from_main_rx.resubscribe(),
                    &mut peer_state,
                )
                .await
                .unwrap();
            assert_eq!(
                Some(NegativePeerSanction::ExcessiveBlockRequests),
                latest_punishment(&peer_loop_handler),
                "request beyond the budget must be punished, not served"
            );

            // The budget renews with the window.
            peer_loop_handler.mock_now = Some(now + Timestamp::seconds(60));
            let mock = Mock::new(vec![request(), served(), Action::Read(PeerMessage::Bye)]);
            peer_loop_handler
                .run(mock, from_main_rx, &mut peer_state)
                .await
                .unwrap();

            drop(to_main_tx);
            drop(peer_broadcast_tx);
        }
    }

    mod archival_mutator_set {
        use neptune_archive::archival_state::ArchivalState;
        use neptune_p2p::peer::archival_mutator_set_request::ArchivalMutatorSetFrame;
        use neptune_p2p::peer::archival_mutator_set_request::ArchivalMutatorSetRequest;
        use tasm_lib::prelude::Tip5;

        use super::block_proposals::genesis_setup;
        use super::block_proposals::TestSetup;
        use super::*;

        const NETWORK: Network = Network::RegTest;

        /// Four blocks on genesis, the same every time, enough outputs for
        /// the inactive filter to hold chunks.
        async fn blocks() -> [Block; 4] {
            fake_valid_sequence_of_blocks_for_tests(
                &Block::genesis(NETWORK),
                Timestamp::hours(1),
                StdRng::seed_from_u64(5550020).random(),
                NETWORK,
            )
            .await
        }

        /// A node that applied the blocks, and the first frame it serves for
        /// the last of them.
        async fn serving_node(cli: cli_args::Args) -> (TestSetup, ArchivalMutatorSetFrame) {
            let mut setup = genesis_setup(cli).await;
            for block in blocks().await {
                setup
                    .peer_loop_handler
                    .global_state_lock
                    .set_new_tip(block)
                    .await
                    .unwrap();
            }
            let tip_hash = setup
                .peer_loop_handler
                .global_state_lock
                .lock_guard()
                .await
                .chain
                .tip_hash();
            let frames = frames_of(&setup, tip_hash, 1).await;
            assert_eq!(1, frames.len(), "the set fits one frame");
            (setup, frames[0].clone())
        }

        /// The set of `setup` as of `block_hash`, cut into `parts` frames.
        async fn frames_of(
            setup: &TestSetup,
            block_hash: Digest,
            parts: u64,
        ) -> Vec<ArchivalMutatorSetFrame> {
            let (path, total_len) = setup
                .peer_loop_handler
                .global_state_lock
                .lock_guard()
                .await
                .chain
                .archival_state()
                .snapshot_mutator_set(block_hash)
                .await
                .unwrap()
                .unwrap();
            let frame_len = usize::try_from(total_len.div_ceil(parts)).unwrap();
            let mut frames = vec![];
            let mut offset = 0;
            while offset < total_len {
                let bytes = ArchivalState::read_stream_frame(&path, offset, frame_len)
                    .await
                    .unwrap();
                frames.push(ArchivalMutatorSetFrame {
                    block_hash,
                    total_len,
                    offset,
                    bytes: bytes.clone(),
                });
                offset += bytes.len() as u64;
            }
            frames
        }

        /// A request to `setup` that meets its target.
        async fn request_from(setup: &TestSetup, block_hash: Digest) -> ArchivalMutatorSetRequest {
            let work = setup
                .peer_loop_handler
                .global_state_lock
                .cli()
                .archival_mutator_set_work();
            ArchivalMutatorSetRequest::solve(
                block_hash,
                0,
                setup.peer_loop_handler.peer_ams_party(),
                setup.peer_loop_handler.own_ams_part().await,
                ArchivalMutatorSetRequest::target(work),
                Digest::default(),
            )
        }

        fn standing(setup: &TestSetup) -> i32 {
            setup
                .peer_loop_handler
                .global_state_lock
                .peers()
                .with_connected(|connected| {
                    connected[&setup.peer_loop_handler.peer_id]
                        .standing
                        .standing
                })
        }

        /// A node that stored the blocks without applying them, as a node
        /// syncing without the set would, connected to a peer that serves
        /// its set for no work.
        async fn receiving_node() -> TestSetup {
            let mut setup = genesis_setup(cli_args::Args::default_with_network(NETWORK)).await;
            setup.peer_loop_handler.peer_handshake_data.extra_data =
                HandshakeData::extra_data(true, Some(0));
            setup
        }

        /// The messages sent to main loop, apart from those about the
        /// connection itself.
        fn messages_to_main(setup: &mut TestSetup) -> Vec<PeerTaskToMain> {
            std::iter::from_fn(|| setup.to_main_rx.try_recv().ok())
                .filter(|message| {
                    !matches!(
                        message,
                        PeerTaskToMain::NewPeer(_) | PeerTaskToMain::DroppedPeer(_)
                    )
                })
                .collect()
        }

        /// Assert that main loop was told, once, that the set as of the block
        /// can be installed, and that the peer loop installed nothing.
        async fn assert_passed_to_main_loop_without_state_change(
            receiver: &mut TestSetup,
            block_hash: Digest,
        ) {
            let messages = messages_to_main(receiver);
            assert!(
                matches!(messages[..], [PeerTaskToMain::ArchivalMutatorSet(hash)] if hash == block_hash)
            );

            let state = receiver
                .peer_loop_handler
                .global_state_lock
                .lock_guard()
                .await;
            let genesis_hash = Block::genesis(NETWORK).hash();
            let set = &state.chain.archival_state().archival_mutator_set;
            assert_eq!(genesis_hash, set.get_sync_label());
            assert_eq!(genesis_hash, state.chain.tip_hash());
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn the_set_is_served_once_and_passed_to_main_loop_after_validation() {
            let (mut sender, frame) =
                serving_node(cli_args::Args::default_with_network(NETWORK)).await;
            let tip_hash = frame.block_hash;
            let request = request_from(&sender, tip_hash).await;
            let sender_standing_before = standing(&sender);

            // One download costs 500; a second one bans before it is served.
            let mock = Mock::new(vec![
                Action::Read(PeerMessage::ArchivalMutatorSetRequest(request)),
                Action::Write(PeerMessage::ArchivalMutatorSet(Box::new(frame.clone()))),
                Action::Read(PeerMessage::ArchivalMutatorSetRequest(request)),
                Action::Read(PeerMessage::Bye),
            ]);
            let banned = sender
                .peer_loop_handler
                .run(
                    mock,
                    sender.from_main_rx.resubscribe(),
                    &mut sender.peer_state,
                )
                .await;
            assert!(banned.is_err(), "the second download must ban");
            assert!(standing(&sender) <= sender_standing_before - 1000);

            // The receiver asks, gets the frame, validates and tells main loop.
            let mut receiver = receiving_node().await;
            let receiver_standing_before = standing(&receiver);
            let own_request = ArchivalMutatorSetRequest::solve(
                tip_hash,
                0,
                receiver.peer_loop_handler.own_ams_part().await,
                receiver.peer_loop_handler.peer_ams_party(),
                ArchivalMutatorSetRequest::target(0),
                Digest::default(),
            );
            let mut receiver_mock = Mock::new(vec![
                Action::Write(PeerMessage::ArchivalMutatorSetRequest(own_request)),
                Action::Write(PeerMessage::BlockNotificationRequest),
                Action::Read(PeerMessage::ArchivalMutatorSet(Box::new(frame))),
                Action::Read(PeerMessage::Bye),
            ]);
            let target_peer = receiver.peer_loop_handler.peer_id;
            receiver
                .peer_loop_handler
                .handle_main_task_message(
                    MainToPeerTask::RequestArchivalMutatorSet {
                        target_peer,
                        block_hash: tip_hash,
                        msa_after: blocks().await[3].mutator_set_accumulator_after().unwrap(),
                    },
                    &mut receiver_mock,
                    &mut receiver.peer_state,
                )
                .await
                .unwrap();
            receiver
                .peer_loop_handler
                .run(
                    receiver_mock,
                    receiver.from_main_rx.resubscribe(),
                    &mut receiver.peer_state,
                )
                .await
                .unwrap();

            assert_passed_to_main_loop_without_state_change(&mut receiver, tip_hash).await;
            assert_eq!(
                receiver_standing_before,
                standing(&receiver),
                "an honest download is not punished"
            );
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn a_set_in_several_frames_is_asked_for_frame_by_frame_and_passed_to_main_loop() {
            let (sender, _frame) =
                serving_node(cli_args::Args::default_with_network(NETWORK)).await;
            let tip_hash = blocks().await[3].hash();
            let frames = frames_of(&sender, tip_hash, 3).await;
            assert_eq!(3, frames.len());

            // A download that died earlier left a file behind.
            let mut receiver = receiving_node().await;
            receiver
                .peer_loop_handler
                .global_state_lock
                .lock_guard()
                .await
                .chain
                .archival_state()
                .receive_mutator_set_frame(tip_hash, 0, b"left behind")
                .await
                .unwrap();

            let first_request = ArchivalMutatorSetRequest::solve(
                tip_hash,
                0,
                receiver.peer_loop_handler.own_ams_part().await,
                receiver.peer_loop_handler.peer_ams_party(),
                ArchivalMutatorSetRequest::target(0),
                Digest::default(),
            );
            let mut actions = vec![];
            for frame in frames {
                let request = ArchivalMutatorSetRequest {
                    offset: frame.offset,
                    ..first_request
                };
                actions.push(Action::Write(PeerMessage::ArchivalMutatorSetRequest(
                    request,
                )));
                if frame.offset == 0 {
                    actions.push(Action::Write(PeerMessage::BlockNotificationRequest));
                }
                actions.push(Action::Read(PeerMessage::ArchivalMutatorSet(Box::new(
                    frame,
                ))));
            }
            actions.push(Action::Read(PeerMessage::Bye));
            let mut mock = Mock::new(actions);
            let target_peer = receiver.peer_loop_handler.peer_id;
            receiver
                .peer_loop_handler
                .handle_main_task_message(
                    MainToPeerTask::RequestArchivalMutatorSet {
                        target_peer,
                        block_hash: tip_hash,
                        msa_after: blocks().await[3].mutator_set_accumulator_after().unwrap(),
                    },
                    &mut mock,
                    &mut receiver.peer_state,
                )
                .await
                .unwrap();
            receiver
                .peer_loop_handler
                .run(
                    mock,
                    receiver.from_main_rx.resubscribe(),
                    &mut receiver.peer_state,
                )
                .await
                .unwrap();

            assert_passed_to_main_loop_without_state_change(&mut receiver, tip_hash).await;
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn a_tampered_set_bans_the_sender_and_changes_nothing() {
            let (_sender, mut frame) =
                serving_node(cli_args::Args::default_with_network(NETWORK)).await;
            let tip_hash = frame.block_hash;
            let middle = frame.bytes.len() / 2;
            frame.bytes[middle] ^= 0xff;

            let mut receiver = receiving_node().await;
            let genesis_hash = Block::genesis(NETWORK).hash();
            let own_request = ArchivalMutatorSetRequest::solve(
                tip_hash,
                0,
                receiver.peer_loop_handler.own_ams_part().await,
                receiver.peer_loop_handler.peer_ams_party(),
                ArchivalMutatorSetRequest::target(0),
                Digest::default(),
            );
            let mut mock = Mock::new(vec![
                Action::Write(PeerMessage::ArchivalMutatorSetRequest(own_request)),
                Action::Write(PeerMessage::BlockNotificationRequest),
                Action::Read(PeerMessage::ArchivalMutatorSet(Box::new(frame))),
                Action::Read(PeerMessage::Bye),
            ]);
            let target_peer = receiver.peer_loop_handler.peer_id;
            receiver
                .peer_loop_handler
                .handle_main_task_message(
                    MainToPeerTask::RequestArchivalMutatorSet {
                        target_peer,
                        block_hash: tip_hash,
                        msa_after: blocks().await[3].mutator_set_accumulator_after().unwrap(),
                    },
                    &mut mock,
                    &mut receiver.peer_state,
                )
                .await
                .unwrap();
            let banned = receiver
                .peer_loop_handler
                .run(
                    mock,
                    receiver.from_main_rx.resubscribe(),
                    &mut receiver.peer_state,
                )
                .await;
            assert!(banned.is_err(), "an invalid set must ban");
            assert!(standing(&receiver) <= -1000);

            let state = receiver
                .peer_loop_handler
                .global_state_lock
                .lock_guard()
                .await;
            let set = &state.chain.archival_state().archival_mutator_set;
            assert_eq!(genesis_hash, set.get_sync_label());
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn a_set_with_a_chunk_too_many_bans_the_sender_and_changes_nothing() {
            let (_sender, mut frame) =
                serving_node(cli_args::Args::default_with_network(NETWORK)).await;
            let tip_hash = frame.block_hash;
            // One more item: the chunk tag and an empty chunk.
            frame.bytes.extend([1, 0, 0, 0, 0, 0, 0, 0, 0]);
            frame.total_len = frame.bytes.len() as u64;

            let mut receiver = receiving_node().await;
            let genesis_hash = Block::genesis(NETWORK).hash();
            let own_request = ArchivalMutatorSetRequest::solve(
                tip_hash,
                0,
                receiver.peer_loop_handler.own_ams_part().await,
                receiver.peer_loop_handler.peer_ams_party(),
                ArchivalMutatorSetRequest::target(0),
                Digest::default(),
            );
            let mut mock = Mock::new(vec![
                Action::Write(PeerMessage::ArchivalMutatorSetRequest(own_request)),
                Action::Write(PeerMessage::BlockNotificationRequest),
                Action::Read(PeerMessage::ArchivalMutatorSet(Box::new(frame))),
                Action::Read(PeerMessage::Bye),
            ]);
            let target_peer = receiver.peer_loop_handler.peer_id;
            receiver
                .peer_loop_handler
                .handle_main_task_message(
                    MainToPeerTask::RequestArchivalMutatorSet {
                        target_peer,
                        block_hash: tip_hash,
                        msa_after: blocks().await[3].mutator_set_accumulator_after().unwrap(),
                    },
                    &mut mock,
                    &mut receiver.peer_state,
                )
                .await
                .unwrap();
            let banned = receiver
                .peer_loop_handler
                .run(
                    mock,
                    receiver.from_main_rx.resubscribe(),
                    &mut receiver.peer_state,
                )
                .await;
            assert!(banned.is_err(), "a set with too many chunks must ban");
            assert!(standing(&receiver) <= -1000);

            let state = receiver
                .peer_loop_handler
                .global_state_lock
                .lock_guard()
                .await;
            let set = &state.chain.archival_state().archival_mutator_set;
            assert_eq!(genesis_hash, set.get_sync_label());
        }

        fn download_of(block: &Block) -> ArchivalMutatorSetDownload {
            ArchivalMutatorSetDownload {
                block_hash: block.hash(),
                expected: block.mutator_set_accumulator_after().unwrap(),
                nonce: Digest::default(),
                next_offset: 0,
                requested_at: Timestamp::now(),
            }
        }

        #[apply(shared_tokio_runtime)]
        async fn a_peer_that_announces_another_block_before_sending_anything_has_refused() {
            let requested = &blocks().await[3];
            let other = Block::genesis(NETWORK);
            for (next_offset, announced, is_refused) in [
                (0, &other, true),
                (0, requested, false),
                (1, &other, false),
                (1, requested, false),
            ] {
                let mut receiver = receiving_node().await;
                receiver.peer_state.archival_mutator_set_download =
                    Some(ArchivalMutatorSetDownload {
                        next_offset,
                        ..download_of(requested)
                    });
                receiver
                    .peer_loop_handler
                    .give_up_refused_download(announced.hash(), &mut receiver.peer_state)
                    .await
                    .unwrap();

                let download = &receiver.peer_state.archival_mutator_set_download;
                assert_eq!(is_refused, download.is_none());
                let peer_id = receiver.peer_loop_handler.peer_id;
                let expected =
                    is_refused.then_some(PeerTaskToMain::ArchivalMutatorSetRefused(peer_id));
                assert_eq!(
                    Vec::from_iter(expected),
                    messages_to_main(&mut receiver),
                    "next offset: {next_offset}"
                );
            }
        }

        #[apply(shared_tokio_runtime)]
        async fn main_loop_is_told_when_a_block_notification_reveals_a_refusal() {
            let mut receiver = receiving_node().await;
            receiver.peer_state.archival_mutator_set_download =
                Some(download_of(&blocks().await[3]));
            let genesis = Block::genesis(NETWORK);
            let announcement = BlockHeaderWithBlockHashWitness::new(
                *genesis.header(),
                HeaderToBlockHashWitness::from(&genesis),
            );
            let mock = Mock::new(vec![
                Action::Read(PeerMessage::BlockNotificationWithPowWitness(Box::new(
                    announcement,
                ))),
                Action::Read(PeerMessage::Bye),
            ]);
            receiver
                .peer_loop_handler
                .run(
                    mock,
                    receiver.from_main_rx.resubscribe(),
                    &mut receiver.peer_state,
                )
                .await
                .unwrap();

            let peer_id = receiver.peer_loop_handler.peer_id;
            assert_eq!(
                vec![PeerTaskToMain::ArchivalMutatorSetRefused(peer_id)],
                messages_to_main(&mut receiver)
            );
        }

        #[apply(shared_tokio_runtime)]
        async fn a_download_is_stalled_only_after_the_timeout_of_one_frame() {
            let mut receiver = receiving_node().await;
            let start = Timestamp::now();
            let timeout = ARCHIVAL_MUTATOR_SET_FRAME_TIMEOUT;
            for (now, is_stalled) in [
                (start, false),
                (start + timeout, false),
                (start + timeout + Timestamp::millis(1), true),
            ] {
                receiver.peer_loop_handler.mock_now = Some(now);
                receiver.peer_state.archival_mutator_set_download = None;
                assert!(!receiver
                    .peer_loop_handler
                    .download_is_stalled(&receiver.peer_state));

                receiver.peer_state.archival_mutator_set_download =
                    Some(ArchivalMutatorSetDownload {
                        requested_at: start,
                        ..download_of(&Block::genesis(NETWORK))
                    });
                assert_eq!(
                    is_stalled,
                    receiver
                        .peer_loop_handler
                        .download_is_stalled(&receiver.peer_state)
                );
            }
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn an_empty_frame_is_punished_and_not_asked_for_again() {
            let (_sender, mut frame) =
                serving_node(cli_args::Args::default_with_network(NETWORK)).await;
            let tip_hash = frame.block_hash;
            frame.bytes.clear();

            let mut receiver = receiving_node().await;
            let standing_before = standing(&receiver);
            let own_request = ArchivalMutatorSetRequest::solve(
                tip_hash,
                0,
                receiver.peer_loop_handler.own_ams_part().await,
                receiver.peer_loop_handler.peer_ams_party(),
                ArchivalMutatorSetRequest::target(0),
                Digest::default(),
            );
            let mut mock = Mock::new(vec![
                Action::Write(PeerMessage::ArchivalMutatorSetRequest(own_request)),
                Action::Write(PeerMessage::BlockNotificationRequest),
                Action::Read(PeerMessage::ArchivalMutatorSet(Box::new(frame))),
                Action::Read(PeerMessage::Bye),
            ]);
            let target_peer = receiver.peer_loop_handler.peer_id;
            receiver
                .peer_loop_handler
                .handle_main_task_message(
                    MainToPeerTask::RequestArchivalMutatorSet {
                        target_peer,
                        block_hash: tip_hash,
                        msa_after: blocks().await[3].mutator_set_accumulator_after().unwrap(),
                    },
                    &mut mock,
                    &mut receiver.peer_state,
                )
                .await
                .unwrap();
            receiver
                .peer_loop_handler
                .run(
                    mock,
                    receiver.from_main_rx.resubscribe(),
                    &mut receiver.peer_state,
                )
                .await
                .unwrap();
            assert!(standing(&receiver) < standing_before);
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn a_request_for_another_block_than_the_tip_is_unwanted() {
            let (mut sender, _frame) =
                serving_node(cli_args::Args::default_with_network(NETWORK)).await;
            let standing_before = standing(&sender);
            let request = request_from(&sender, Block::genesis(NETWORK).hash()).await;
            let mock = Mock::new(vec![
                Action::Read(PeerMessage::ArchivalMutatorSetRequest(request)),
                Action::Read(PeerMessage::Bye),
            ]);
            sender
                .peer_loop_handler
                .run(
                    mock,
                    sender.from_main_rx.resubscribe(),
                    &mut sender.peer_state,
                )
                .await
                .unwrap();
            assert_eq!(
                standing_before + NegativePeerSanction::UnwantedMessage.severity(),
                standing(&sender)
            );
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn a_snapshot_is_still_served_after_the_tip_moved() {
            let mut setup = genesis_setup(cli_args::Args::default_with_network(NETWORK)).await;
            let blocks = blocks().await;
            for block in &blocks[..3] {
                setup
                    .peer_loop_handler
                    .global_state_lock
                    .set_new_tip(block.clone())
                    .await
                    .unwrap();
            }
            let old_tip = blocks[2].hash();
            let frames = frames_of(&setup, old_tip, 2).await;
            assert_eq!(2, frames.len());
            setup
                .peer_loop_handler
                .global_state_lock
                .set_new_tip(blocks[3].clone())
                .await
                .unwrap();

            let later_frame = ArchivalMutatorSetRequest {
                offset: frames[1].offset,
                ..request_from(&setup, old_tip).await
            };
            let mock = Mock::new(vec![
                Action::Read(PeerMessage::ArchivalMutatorSetRequest(later_frame)),
                Action::Write(PeerMessage::ArchivalMutatorSet(Box::new(frames[1].clone()))),
                Action::Read(PeerMessage::Bye),
            ]);
            setup
                .peer_loop_handler
                .run(
                    mock,
                    setup.from_main_rx.resubscribe(),
                    &mut setup.peer_state,
                )
                .await
                .unwrap();
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn a_later_frame_is_not_served_and_no_snapshot_taken_when_no_download_started() {
            for offset in [1, u64::MAX] {
                let mut setup = genesis_setup(cli_args::Args::default_with_network(NETWORK)).await;
                for block in blocks().await {
                    setup
                        .peer_loop_handler
                        .global_state_lock
                        .set_new_tip(block)
                        .await
                        .unwrap();
                }
                let tip_hash = blocks().await[3].hash();
                let later_frame = ArchivalMutatorSetRequest {
                    offset,
                    ..request_from(&setup, tip_hash).await
                };
                let mock = Mock::new(vec![
                    Action::Read(PeerMessage::ArchivalMutatorSetRequest(later_frame)),
                    Action::Read(PeerMessage::Bye),
                ]);
                setup
                    .peer_loop_handler
                    .run(
                        mock,
                        setup.from_main_rx.resubscribe(),
                        &mut setup.peer_state,
                    )
                    .await
                    .unwrap();
                let snapshot = setup
                    .peer_loop_handler
                    .global_state_lock
                    .lock_guard()
                    .await
                    .chain
                    .archival_state()
                    .existing_mutator_set_snapshot(tip_hash)
                    .await
                    .unwrap();
                assert!(snapshot.is_none());
            }
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn one_frame_costs_the_whole_download() {
            let (mut sender, frame) =
                serving_node(cli_args::Args::default_with_network(NETWORK)).await;
            let standing_before = standing(&sender);
            let request = request_from(&sender, frame.block_hash).await;
            let mock = Mock::new(vec![
                Action::Read(PeerMessage::ArchivalMutatorSetRequest(request)),
                Action::Write(PeerMessage::ArchivalMutatorSet(Box::new(frame))),
                Action::Read(PeerMessage::Bye),
            ]);
            sender
                .peer_loop_handler
                .run(
                    mock,
                    sender.from_main_rx.resubscribe(),
                    &mut sender.peer_state,
                )
                .await
                .unwrap();
            assert_eq!(standing_before - 500, standing(&sender));
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn a_peer_that_wants_too_much_work_is_not_asked() {
            let mut receiver = receiving_node().await;
            receiver.peer_loop_handler.peer_handshake_data.extra_data =
                HandshakeData::extra_data(true, Some(MAX_ARCHIVAL_MUTATOR_SET_WORK + 1));
            let mut mock = Mock::new(vec![]);
            let target_peer = receiver.peer_loop_handler.peer_id;
            receiver
                .peer_loop_handler
                .handle_main_task_message(
                    MainToPeerTask::RequestArchivalMutatorSet {
                        target_peer,
                        block_hash: Block::genesis(NETWORK).hash(),
                        msa_after: MutatorSetAccumulator::default(),
                    },
                    &mut mock,
                    &mut receiver.peer_state,
                )
                .await
                .unwrap();
            assert!(receiver.peer_state.archival_mutator_set_download.is_none());
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn a_ticket_below_the_target_costs_a_whole_download_and_serves_nothing() {
            let mut cli = cli_args::Args::default_with_network(NETWORK);
            cli.archival_mutator_set_work = Some(10);
            let (mut sender, frame) = serving_node(cli).await;
            let standing_before = standing(&sender);

            // Walk the nonce on from a solution until it misses the target.
            let mut request = request_from(&sender, frame.block_hash).await;
            let requester = sender.peer_loop_handler.peer_ams_party();
            let server = sender.peer_loop_handler.own_ams_part().await;
            let target = ArchivalMutatorSetRequest::target(10);
            while request.meets(requester, server, target) {
                request.nonce = Tip5::hash(&request.nonce);
            }

            let mock = Mock::new(vec![
                Action::Read(PeerMessage::ArchivalMutatorSetRequest(request)),
                Action::Read(PeerMessage::Bye),
            ]);
            sender
                .peer_loop_handler
                .run(
                    mock,
                    sender.from_main_rx.resubscribe(),
                    &mut sender.peer_state,
                )
                .await
                .unwrap();
            assert_eq!(standing_before - 500, standing(&sender));
        }
    }

    mod transactions {
        use neptune_consensus::proof_abstractions::tasm::program::TritonVmProofJobOptions;
        use neptune_consensus::proof_abstractions::triton_vm_job_queue::vm_job_queue;
        use neptune_consensus::transaction::primitive_witness::PrimitiveWitness;
        use neptune_mempool::transaction_proof_quality::TransactionProofQuality;
        use strum::IntoEnumIterator;

        use super::*;
        use crate::application::loops::main_loop::proof_upgrader::PrimitiveWitnessToProofCollection;
        use crate::application::loops::main_loop::proof_upgrader::PrimitiveWitnessToSingleProof;
        use crate::tests::shared::blocks::fake_valid_deterministic_successor;
        use crate::tests::shared::mock_tx::genesis_tx_with_proof_type;

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn receive_transaction_request() {
            let network = Network::Main;
            let dummy_tx = invalid_empty_single_proof_transaction();
            let txid = dummy_tx.kernel.txid();

            for (transaction_is_known, blocks_only) in
                [(false, false), (true, false), (false, true), (true, true)]
            {
                let cli = cli_args::Args {
                    blocks_only,
                    ..cli_args::Args::default_with_network(network)
                };
                let (_peer_broadcast_tx, from_main_rx, to_main_tx, _, _, _, mut state_lock, _hsd) =
                    get_test_genesis_setup(1, cli).await.unwrap();
                if transaction_is_known {
                    state_lock
                        .lock_guard_mut()
                        .await
                        .mempool_insert(dummy_tx.clone(), UpgradePriority::Irrelevant)
                        .await;
                }

                let mock = if transaction_is_known {
                    Mock::new(vec![
                        Action::Read(PeerMessage::TransactionRequest(txid)),
                        Action::Write(PeerMessage::Transaction(Box::new(
                            (&dummy_tx).try_into().unwrap(),
                        ))),
                        Action::Read(PeerMessage::Bye),
                    ])
                } else {
                    Mock::new(vec![
                        Action::Read(PeerMessage::TransactionRequest(txid)),
                        Action::Read(PeerMessage::Bye),
                    ])
                };

                let hsd = get_dummy_handshake_data_for_genesis(network);
                let peer_address = get_dummy_socket_address(0);
                let mut peer_state = MutablePeerState::new(hsd.tip_header.height);
                let mut peer_loop_handler = PeerLoopHandler::new(
                    to_main_tx,
                    state_lock,
                    pseudorandom_peer_id(&peer_address),
                    socketaddr_to_multiaddr(peer_address),
                    hsd,
                    true,
                );

                peer_loop_handler
                    .run(mock, from_main_rx, &mut peer_state)
                    .await
                    .unwrap();
            }
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn empty_mempool_request_tx_test() {
            // In this scenario the client receives a transaction notification from
            // a peer of a transaction it doesn't know; the client must then request it.

            let network = Network::Testnet(42);
            let (
                _peer_broadcast_tx,
                from_main_rx_clone,
                to_main_tx,
                mut to_main_rx1,
                _,
                _,
                state_lock,
                _hsd,
            ) = get_test_genesis_setup(
                1,
                cli_args::Args {
                    min_relay_pctx_fee_per_input: NativeCurrencyAmount::coins(0),
                    ..cli_args::Args::default_with_network(network)
                },
            )
            .await
            .unwrap();

            let spending_key = state_lock
                .lock_guard()
                .await
                .wallet_state
                .wallet_entropy
                .nth_symmetric_key_for_tests(0);
            let genesis_block = Block::genesis(network);
            let now = genesis_block.kernel.header.timestamp;
            let config = TxCreationConfig::default()
                .recover_change_off_chain(spending_key.into())
                .with_prover_capability(TxProvingCapability::ProofCollection);
            let consensus_rule_set = ConsensusRuleSet::infer_from(network, BlockHeight::genesis());
            let transaction_1: Transaction = state_lock
                .api()
                .tx_initiator_internal()
                .create_transaction(
                    Default::default(),
                    NativeCurrencyAmount::coins(0),
                    now,
                    config,
                    consensus_rule_set,
                )
                .await
                .unwrap()
                .transaction
                .into();

            // Build the resulting transaction notification
            let tx_notification: TransactionNotification = (&transaction_1).try_into().unwrap();
            let mock = Mock::new(vec![
                Action::Read(PeerMessage::TransactionNotification(tx_notification)),
                Action::Write(PeerMessage::TransactionRequest(tx_notification.txid)),
                Action::Read(PeerMessage::Transaction(Box::new(
                    (&transaction_1).try_into().unwrap(),
                ))),
                Action::Read(PeerMessage::Bye),
            ]);

            let (hsd_1, _sa_1) = get_dummy_peer_connection_data_genesis(network, 1);

            // Mock a timestamp to allow transaction to be considered valid
            let peer_address = get_dummy_socket_address(0);
            let mut peer_loop_handler = PeerLoopHandler::with_mocked_time(
                to_main_tx,
                state_lock.clone(),
                pseudorandom_peer_id(&peer_address),
                socketaddr_to_multiaddr(peer_address),
                hsd_1,
                false,
                now,
            );

            let mut peer_state = MutablePeerState::new(hsd_1.tip_header.height);

            assert!(
                state_lock.lock_guard().await.mempool().is_empty(),
                "Mempool must be empty at init"
            );
            peer_loop_handler
                .run(mock, from_main_rx_clone, &mut peer_state)
                .await
                .unwrap();

            // Transaction must be sent to `main_loop`. The transaction is stored to the mempool
            // by the `main_loop`.
            match to_main_rx1.recv().await {
                Some(PeerTaskToMain::Transaction(_)) => (),
                _ => panic!("Must receive remove of peer block max height"),
            };
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn populated_mempool_request_tx_test() -> Result<()> {
            // In this scenario the peer is informed of a transaction that it already knows

            let network = Network::Testnet(42);
            let (
                _peer_broadcast_tx,
                from_main_rx_clone,
                to_main_tx,
                mut to_main_rx1,
                _,
                _,
                mut state_lock,
                _hsd,
            ) = get_test_genesis_setup(1, cli_args::Args::default_with_network(network))
                .await
                .unwrap();
            let spending_key = state_lock
                .lock_guard()
                .await
                .wallet_state
                .wallet_entropy
                .nth_symmetric_key_for_tests(0);

            let genesis_block = Block::genesis(network);
            let now = genesis_block.kernel.header.timestamp;
            let config = TxCreationConfig::default()
                .recover_change_off_chain(spending_key.into())
                .with_prover_capability(TxProvingCapability::ProofCollection);
            let consensus_rule_set = ConsensusRuleSet::infer_from(network, BlockHeight::genesis());
            let transaction_1: Transaction = state_lock
                .api()
                .tx_initiator_internal()
                .create_transaction(
                    Default::default(),
                    NativeCurrencyAmount::coins(0),
                    now,
                    config,
                    consensus_rule_set,
                )
                .await
                .unwrap()
                .transaction
                .into();

            let (hsd_1, sa_1) = get_dummy_peer_connection_data_genesis(network, 1);
            let mut peer_loop_handler = PeerLoopHandler::new(
                to_main_tx,
                state_lock.clone(),
                pseudorandom_peer_id(&sa_1),
                socketaddr_to_multiaddr(sa_1),
                hsd_1,
                true,
            );
            let mut peer_state = MutablePeerState::new(hsd_1.tip_header.height);

            assert!(
                state_lock.lock_guard().await.mempool().is_empty(),
                "Mempool must be empty at init"
            );
            state_lock
                .lock_guard_mut()
                .await
                .mempool_insert(transaction_1.clone(), UpgradePriority::Irrelevant)
                .await;
            assert!(
                !state_lock.lock_guard().await.mempool().is_empty(),
                "Mempool must be non-empty after insertion"
            );

            // Run the peer loop and verify expected exchange -- namely that the
            // tx notification is received and the the transaction is *not*
            // requested.
            let tx_notification: TransactionNotification = (&transaction_1).try_into().unwrap();
            let mock = Mock::new(vec![
                Action::Read(PeerMessage::TransactionNotification(tx_notification)),
                Action::Read(PeerMessage::Bye),
            ]);
            peer_loop_handler
                .run(mock, from_main_rx_clone, &mut peer_state)
                .await
                .unwrap();

            // nothing is allowed to be sent to `main_loop`
            match to_main_rx1.try_recv() {
                Err(TryRecvError::Empty) => (),
                Err(TryRecvError::Disconnected) => panic!("to_main channel must still be open"),
                Ok(_) => panic!("to_main channel must be empty"),
            };
            Ok(())
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn accepts_tx_with_updated_mutator_set() {
            // Scenario: node has transaction in mempool and receives
            // transaction notification for the same transaction with an updated
            // mutator set. The node must request the new transaction and it
            // must be passed on to main loop.
            //
            // Both ProofCollection and SingleProof backed transactions are
            // tested.
            let network = Network::Testnet(42);

            for proof_type in TransactionProofQuality::iter() {
                let proof_job_options = TritonVmProofJobOptions::default();
                let upgrade =
                    async |primitive_witness: PrimitiveWitness,
                           consensus_rule_set: ConsensusRuleSet| {
                        match proof_type {
                            TransactionProofQuality::ProofCollection => {
                                PrimitiveWitnessToProofCollection { primitive_witness }
                                    .upgrade(vm_job_queue(), &proof_job_options, consensus_rule_set)
                                    .await
                                    .unwrap()
                            }
                            TransactionProofQuality::SingleProof => {
                                PrimitiveWitnessToSingleProof { primitive_witness }
                                    .upgrade(vm_job_queue(), &proof_job_options, consensus_rule_set)
                                    .await
                                    .unwrap()
                            }
                        }
                    };

                let (
                    main_to_peer_tx,
                    from_main_rx,
                    to_main_tx,
                    mut to_main_rx,
                    _,
                    _,
                    mut state_lock,
                    _hsd,
                ) = get_test_genesis_setup(
                    1,
                    cli_args::Args {
                        min_relay_pctx_fee_per_input: NativeCurrencyAmount::coins(0),
                        ..cli_args::Args::default_with_network(network)
                    },
                )
                .await
                .unwrap();
                let consensus_rule_set =
                    ConsensusRuleSet::infer_from(network, BlockHeight::genesis());
                let fee: NativeCurrencyAmount = 0.2f64.try_into().unwrap();
                let pw_genesis =
                    genesis_tx_with_proof_type(TxProvingCapability::PrimitiveWitness, network, fee)
                        .await
                        .proof
                        .clone()
                        .into_primitive_witness();

                let tx_synced_to_genesis = upgrade(pw_genesis.clone(), consensus_rule_set).await;

                let genesis_block = Block::genesis(network);
                let block1 = fake_valid_deterministic_successor(&genesis_block, network).await;
                state_lock
                    .lock_guard_mut()
                    .await
                    .set_new_tip(block1.clone())
                    .await
                    .unwrap();

                state_lock
                    .lock_guard_mut()
                    .await
                    .mempool_insert(tx_synced_to_genesis, UpgradePriority::Irrelevant)
                    .await;

                // Mempool should now contain the unsynced transaction. Tip is block 1.
                let pw_block1 =
                    pw_genesis.update_with_new_ms_data(block1.mutator_set_update(network).unwrap());
                let tx_synced_to_block1 = upgrade(pw_block1, consensus_rule_set).await;

                let tx_notification: TransactionNotification =
                    (&tx_synced_to_block1).try_into().unwrap();
                let mock = Mock::new(vec![
                    Action::Read(PeerMessage::TransactionNotification(tx_notification)),
                    Action::Write(PeerMessage::TransactionRequest(tx_notification.txid)),
                    Action::Read(PeerMessage::Transaction(Box::new(
                        (&tx_synced_to_block1).try_into().unwrap(),
                    ))),
                    Action::Read(PeerMessage::Bye),
                ]);

                // Mock a timestamp to allow transaction to be considered valid
                let now = tx_synced_to_block1.kernel.timestamp;
                let (hsd_1, sa_1) = get_dummy_peer_connection_data_genesis(network, 1);
                let mut peer_loop_handler = PeerLoopHandler::with_mocked_time(
                    to_main_tx,
                    state_lock.clone(),
                    pseudorandom_peer_id(&sa_1),
                    socketaddr_to_multiaddr(sa_1),
                    hsd_1,
                    false,
                    now,
                );

                let mut peer_state = MutablePeerState::new(hsd_1.tip_header.height);
                peer_loop_handler
                    .run(mock, from_main_rx, &mut peer_state)
                    .await
                    .unwrap();

                // Transaction must be sent to `main_loop`. The transaction is stored to the mempool
                // by the `main_loop`.
                match to_main_rx.recv().await {
                    Some(PeerTaskToMain::Transaction(_)) => (),
                    _ => panic!("Main loop must receive new transaction"),
                };

                drop(to_main_rx);
                drop(main_to_peer_tx);
            }
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn requests_and_admits_tx_synced_to_recent_ancestor() {
            let network = Network::Testnet(42);
            let (
                main_to_peer_tx,
                from_main_rx_clone,
                to_main_tx,
                mut to_main_rx,
                _,
                _,
                mut state_lock,
                _hsd,
            ) = get_test_genesis_setup(
                1,
                cli_args::Args {
                    min_relay_pctx_fee_per_input: NativeCurrencyAmount::coins(0),
                    ..cli_args::Args::default_with_network(network)
                },
            )
            .await
            .unwrap();

            let fee = NativeCurrencyAmount::coins(1);
            let pctx =
                genesis_tx_with_proof_type(TxProvingCapability::ProofCollection, network, fee)
                    .await;

            // A block is received. The transaction is now one block behind the
            // tip.
            let genesis_block = Block::genesis(network);
            let block1 = fake_valid_deterministic_successor(&genesis_block, network).await;
            state_lock
                .lock_guard_mut()
                .await
                .set_new_tip(block1.clone())
                .await
                .unwrap();
            let genesis_msh = genesis_block
                .mutator_set_accumulator_after()
                .unwrap()
                .hash();
            assert_eq!(genesis_msh, pctx.kernel.mutator_set_hash);
            assert_ne!(
                genesis_msh,
                block1.mutator_set_accumulator_after().unwrap().hash()
            );

            let tx_notification: TransactionNotification = pctx.as_ref().try_into().unwrap();
            let mock = Mock::new(vec![
                Action::Read(PeerMessage::TransactionNotification(tx_notification)),
                Action::Write(PeerMessage::TransactionRequest(tx_notification.txid)),
                Action::Read(PeerMessage::Transaction(Box::new(
                    pctx.as_ref().try_into().unwrap(),
                ))),
                Action::Read(PeerMessage::Bye),
            ]);

            // Mock a timestamp to allow transaction to be considered valid
            let now = pctx.kernel.timestamp;
            let (hsd_1, sa_1) = get_dummy_peer_connection_data_genesis(network, 1);
            let mut peer_loop_handler = PeerLoopHandler::with_mocked_time(
                to_main_tx,
                state_lock.clone(),
                pseudorandom_peer_id(&sa_1),
                socketaddr_to_multiaddr(sa_1),
                hsd_1,
                false,
                now,
            );
            let mut peer_state = MutablePeerState::new(hsd_1.tip_header.height);
            peer_loop_handler
                .run(mock, from_main_rx_clone, &mut peer_state)
                .await
                .unwrap();

            match to_main_rx.recv().await {
                Some(PeerTaskToMain::Transaction(transaction)) => {
                    assert_eq!(block1.hash(), transaction.confirmable_for_block);
                    assert_eq!(pctx.kernel, transaction.transaction.kernel);
                }
                _ => panic!("Main loop must receive the transaction"),
            }

            drop(main_to_peer_tx);
        }

        /// A notification for a transaction built against a mutator set that
        /// is neither the tip's nor a recent ancestor's is ignored.
        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn ignores_tx_notification_for_unknown_mutator_set() {
            let network = Network::Main;
            let (
                main_to_peer_tx,
                from_main_rx_clone,
                to_main_tx,
                mut to_main_rx,
                _,
                _,
                state_lock,
                hsd,
            ) = get_test_genesis_setup(
                1,
                cli_args::Args {
                    min_relay_pctx_fee_per_input: NativeCurrencyAmount::coins(0),
                    ..cli_args::Args::default_with_network(network)
                },
            )
            .await
            .unwrap();

            let tx_notification = TransactionNotification {
                txid: invalid_empty_single_proof_transaction().kernel.txid(),
                mutator_set_hash: Digest::default(),
                proof_quality: TransactionProofQuality::ProofCollection,
                fee: NativeCurrencyAmount::coins(1),
                num_inputs: 1,
                num_outputs: 1,
            };
            let mock = Mock::new(vec![
                Action::Read(PeerMessage::TransactionNotification(tx_notification)),
                Action::Read(PeerMessage::Bye),
            ]);

            let peer_address = get_dummy_socket_address(0);
            let mut peer_loop_handler = PeerLoopHandler::new(
                to_main_tx,
                state_lock,
                pseudorandom_peer_id(&peer_address),
                socketaddr_to_multiaddr(peer_address),
                hsd,
                true,
            );
            let mut peer_state = MutablePeerState::new(hsd.tip_header.height);
            peer_loop_handler
                .run(mock, from_main_rx_clone, &mut peer_state)
                .await
                .unwrap();

            match to_main_rx.try_recv() {
                Err(TryRecvError::Empty) => (),
                Err(TryRecvError::Disconnected) => panic!("to_main channel must still be open"),
                Ok(_) => panic!("to_main channel must be empty"),
            };

            drop(main_to_peer_tx);
        }

        #[apply(shared_tokio_runtime)]
        async fn dont_request_pctx_with_low_fee() {
            let network = Network::Testnet(42);
            let (
                main_to_peer_tx,
                from_main_rx_clone,
                to_main_tx,
                to_main_rx,
                _,
                _,
                state_lock,
                hsd,
            ) = get_test_genesis_setup(1, cli_args::Args::default_with_network(network))
                .await
                .unwrap();
            let fee = NativeCurrencyAmount::from_nau(500);
            let pctx =
                genesis_tx_with_proof_type(TxProvingCapability::ProofCollection, network, fee)
                    .await;

            let tx_notification: TransactionNotification = (pctx.as_ref()).try_into().unwrap();
            let mock = Mock::new(vec![
                Action::Read(PeerMessage::TransactionNotification(tx_notification)),
                Action::Read(PeerMessage::Bye),
            ]);

            // Mock a timestamp to allow transaction to be considered valid
            let peer_address = get_dummy_socket_address(0);
            let mut peer_loop_handler = PeerLoopHandler::new(
                to_main_tx,
                state_lock,
                pseudorandom_peer_id(&peer_address),
                socketaddr_to_multiaddr(peer_address),
                hsd,
                true,
            );

            let mut peer_state = MutablePeerState::new(hsd.tip_header.height);
            peer_loop_handler
                .run(mock, from_main_rx_clone, &mut peer_state)
                .await
                .unwrap();

            drop(to_main_rx);
            drop(main_to_peer_tx);
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn zero_input_pctx_pays_the_one_input_floor() {
            use neptune_consensus::transaction::transaction_kernel::TransactionKernelModifier;

            let network = Network::Testnet(42);
            let (
                main_to_peer_tx,
                from_main_rx_clone,
                to_main_tx,
                mut to_main_rx,
                _,
                _,
                state_lock,
                _,
            ) = get_test_genesis_setup(1, cli_args::Args::default_with_network(network))
                .await
                .unwrap();
            let pctx = genesis_tx_with_proof_type(
                TxProvingCapability::ProofCollection,
                network,
                NativeCurrencyAmount::from_nau(0),
            )
            .await;
            let no_inputs = Transaction {
                kernel: TransactionKernelModifier::default()
                    .inputs(vec![])
                    .modify(pctx.kernel.clone()),
                proof: pctx.proof.clone(),
            };

            let mock = Mock::new(vec![
                Action::Read(PeerMessage::Transaction(Box::new(
                    (&no_inputs).try_into().unwrap(),
                ))),
                Action::Read(PeerMessage::Bye),
            ]);

            let peer_address = get_dummy_socket_address(0);
            let peer_hsd = get_dummy_handshake_data_for_genesis(network);
            let mut peer_loop_handler = PeerLoopHandler::new(
                to_main_tx,
                state_lock.clone(),
                pseudorandom_peer_id(&peer_address),
                socketaddr_to_multiaddr(peer_address),
                peer_hsd,
                true,
            );
            peer_loop_handler
                .run_wrapper(mock, from_main_rx_clone)
                .await
                .unwrap();

            assert_eq!(Err(TryRecvError::Empty), to_main_rx.try_recv());
            let latest_sanction = state_lock
                .peers()
                .stored_standing(peer_address.ip())
                .await
                .unwrap();
            assert_eq!(
                NegativePeerSanction::UnrelayableTransaction,
                latest_sanction.latest_punishment.unwrap().0
            );

            drop(to_main_rx);
            drop(main_to_peer_tx);
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn dont_accept_pctx_with_low_fee() {
            let network = Network::Testnet(42);
            let (
                main_to_peer_tx,
                from_main_rx_clone,
                to_main_tx,
                mut to_main_rx,
                _,
                _,
                state_lock,
                _,
            ) = get_test_genesis_setup(1, cli_args::Args::default_with_network(network))
                .await
                .unwrap();
            let fee = NativeCurrencyAmount::from_nau(500);
            let pctx =
                genesis_tx_with_proof_type(TxProvingCapability::ProofCollection, network, fee)
                    .await;

            let mock = Mock::new(vec![
                Action::Read(PeerMessage::Transaction(Box::new(
                    pctx.as_ref().try_into().unwrap(),
                ))),
                Action::Read(PeerMessage::Bye),
            ]);

            let peer_address = get_dummy_socket_address(0);
            let peer_hsd = get_dummy_handshake_data_for_genesis(network);
            let mut peer_loop_handler = PeerLoopHandler::new(
                to_main_tx,
                state_lock.clone(),
                pseudorandom_peer_id(&peer_address),
                socketaddr_to_multiaddr(peer_address),
                peer_hsd,
                true,
            );

            peer_loop_handler
                .run_wrapper(mock, from_main_rx_clone)
                .await
                .unwrap();

            assert_eq!(
                Err(TryRecvError::Empty),
                to_main_rx.try_recv(),
                "Tx must not be sent to main"
            );

            let latest_sanction = state_lock
                .peers()
                .stored_standing(peer_address.ip())
                .await
                .unwrap();
            assert_eq!(
                NegativePeerSanction::UnrelayableTransaction,
                latest_sanction
                    .latest_punishment
                    .expect("peer must be sanctioned for sending no-relay tx")
                    .0
            );

            drop(to_main_rx);
            drop(main_to_peer_tx);
        }
    }

    mod blocks_only {
        use neptune_mempool::transaction_proof_quality::TransactionProofQuality;
        use neptune_p2p::peer::link_tx_notification::LinkTxNotification;

        use super::block_proposals::genesis_setup;
        use super::*;

        fn tx_notification(setup: &block_proposals::TestSetup) -> TransactionNotification {
            TransactionNotification {
                txid: invalid_empty_single_proof_transaction().kernel.txid(),
                mutator_set_hash: setup
                    .genesis_block
                    .mutator_set_accumulator_after()
                    .unwrap()
                    .hash(),
                proof_quality: TransactionProofQuality::SingleProof,
                fee: NativeCurrencyAmount::coins(1),
                num_inputs: 1,
                num_outputs: 1,
            }
        }

        fn link_tx_notification(setup: &block_proposals::TestSetup) -> LinkTxNotification {
            LinkTxNotification {
                txid: invalid_empty_single_proof_transaction().kernel.txid(),
                mutator_set_hash: setup
                    .genesis_block
                    .mutator_set_accumulator_after()
                    .unwrap()
                    .hash(),
                fee: NativeCurrencyAmount::coins(1),
                num_inputs: 1,
                num_outputs: 1,
                num_thruputs: 0,
            }
        }

        fn peer_standing(setup: &block_proposals::TestSetup) -> i32 {
            setup
                .peer_loop_handler
                .global_state_lock
                .peers()
                .with_connected(|connected| connected.values().next().unwrap().standing().standing)
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn blocks_only_node_ignores_old_peers_transactions_and_disconnects_new_ones() {
            let network = Network::Main;
            let cli = cli_args::Args {
                blocks_only: true,
                ..cli_args::Args::default_with_network(network)
            };
            let mut setup = genesis_setup(cli).await;
            let transaction = Box::new(
                (&invalid_empty_single_proof_transaction())
                    .try_into()
                    .unwrap(),
            );
            let messages = [
                PeerMessage::TransactionNotification(tx_notification(&setup)),
                PeerMessage::Transaction(transaction),
                PeerMessage::LinkTxNotification(link_tx_notification(&setup)),
            ];

            let mut expected_standing = 0;
            for (version, disconnects) in [("0.19.0", false), ("0.19.1", true)] {
                setup.peer_loop_handler.peer_handshake_data.version =
                    VersionString::new_from_str(version);
                for message in messages.clone() {
                    // Nothing may be requested or sent in return.
                    let mut stream = Mock::new(vec![]);
                    let disconnect = setup
                        .peer_loop_handler
                        .handle_peer_message(message, &mut stream, &mut setup.peer_state)
                        .await
                        .unwrap();
                    assert_eq!(disconnects, disconnect, "version {version}");

                    if disconnects {
                        expected_standing += NegativePeerSanction::UnwantedMessage.severity();
                    }
                    assert_eq!(
                        expected_standing,
                        peer_standing(&setup),
                        "version {version}"
                    );
                }
            }

            assert!(
                matches!(setup.to_main_rx.try_recv(), Err(TryRecvError::Empty)),
                "nothing may reach the main loop"
            );
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn transactions_are_announced_only_to_relaying_peers_also_if_we_are_blocks_only() {
            // Ensure that a blocks-only node relays transactions it has in
            // mempool since they must originate from this node. And ensure
            // that transactions are only relayed to peers that accept
            // transactions.

            let network = Network::Main;
            for (blocks_only, peer_relays) in
                [(false, true), (false, false), (true, true), (true, false)]
            {
                let cli = cli_args::Args {
                    blocks_only,
                    ..cli_args::Args::default_with_network(network)
                };
                let mut setup = genesis_setup(cli).await;
                let mut peer_handshake_data = setup.peer_loop_handler.peer_handshake_data;
                peer_handshake_data.extra_data = HandshakeData::extra_data(peer_relays, None);
                setup.peer_loop_handler = PeerLoopHandler::new(
                    setup.to_main_tx.clone(),
                    setup.peer_loop_handler.global_state_lock.clone(),
                    setup.peer_loop_handler.peer_id,
                    setup.peer_loop_handler.peer_address.clone(),
                    peer_handshake_data,
                    true,
                );

                let tx_notification = tx_notification(&setup);
                let link_tx_notification = link_tx_notification(&setup);
                let from_main = [
                    (
                        MainToPeerTask::TransactionNotification(tx_notification),
                        PeerMessage::TransactionNotification(tx_notification),
                    ),
                    (
                        MainToPeerTask::LinkTxNotification(link_tx_notification),
                        PeerMessage::LinkTxNotification(link_tx_notification),
                    ),
                ];
                for (task, announcement) in from_main {
                    let expected = if peer_relays {
                        vec![Action::Write(announcement)]
                    } else {
                        vec![]
                    };
                    let mut stream = Mock::new(expected);
                    setup
                        .peer_loop_handler
                        .handle_main_task_message(task, &mut stream, &mut setup.peer_state)
                        .await
                        .unwrap();
                    assert!(
                        stream.is_done(),
                        "blocks-only {blocks_only}, peer relays {peer_relays}"
                    );
                }
            }
        }
    }

    mod block_proposals {
        use std::net::IpAddr;

        use neptune_p2p::block_proposal_notification::BlockProposalNotification;
        use neptune_p2p::peer::peer_info::pseudorandom_peer_id;

        use super::*;
        use crate::tests::shared::blocks::fake_valid_deterministic_successor;

        pub(super) struct TestSetup {
            pub(super) peer_loop_handler: PeerLoopHandler,
            pub(super) to_main_rx: mpsc::Receiver<PeerTaskToMain>,
            pub(super) from_main_rx: broadcast::Receiver<MainToPeerTask>,
            pub(super) peer_state: MutablePeerState,
            pub(super) to_main_tx: mpsc::Sender<PeerTaskToMain>,
            pub(super) genesis_block: Block,
            pub(super) peer_broadcast_tx: broadcast::Sender<MainToPeerTask>,
        }

        pub(super) async fn genesis_setup(cli: cli_args::Args) -> TestSetup {
            let network = cli.network;
            let peer_count = 1;
            let (peer_broadcast_tx, from_main_rx, to_main_tx, to_main_rx, _, _, alice, _hsd) =
                get_test_genesis_setup(peer_count, cli).await.unwrap();
            let peer_hsd = get_dummy_handshake_data_for_genesis(network);
            let peer_ma = alice
                .peers()
                .with_connected(|connected| connected.values().next().unwrap().address());
            let peer_sa = peer_ma
                .iter()
                .find_map(|p| match p {
                    Protocol::Ip4(ip) => Some(SocketAddr::new(ip.into(), 0)),
                    Protocol::Ip6(ip) => Some(SocketAddr::new(ip.into(), 0)),
                    _ => None,
                })
                .and_then(|mut s| {
                    peer_ma
                        .iter()
                        .find_map(|p| match p {
                            Protocol::Tcp(port) | Protocol::Udp(port) => Some(port),
                            _ => None,
                        })
                        .map(|p| {
                            s.set_port(p);
                            s
                        })
                })
                .expect("genesis setup peer multiaddress must be IP address");
            let peer_loop_handler = PeerLoopHandler::new(
                to_main_tx.clone(),
                alice.clone(),
                pseudorandom_peer_id(&peer_sa),
                peer_ma,
                peer_hsd,
                true,
            );
            let peer_state = MutablePeerState::new(peer_hsd.tip_header.height);

            // (peer_loop_handler, to_main_rx1)
            TestSetup {
                peer_broadcast_tx,
                peer_loop_handler,
                to_main_rx,
                from_main_rx,
                peer_state,
                to_main_tx,
                genesis_block: Block::genesis(network),
            }
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn reject_foreign_block_proposals_and_notifications() {
            let network = Network::Testnet(42);
            let reject_all = cli_args::Args {
                ignore_foreign_compositions: true,
                network,
                ..Default::default()
            };
            let other_ip: IpAddr = "255.254.253.252".parse().unwrap();
            let not_whitelisted = cli_args::Args {
                whitelisted_composers: vec![other_ip],
                network,
                ..Default::default()
            };

            let block1 =
                fake_valid_deterministic_successor(&Block::genesis(network), network).await;

            let msgs = [
                PeerMessage::BlockProposalNotification(BlockProposalNotification::from(&block1)),
                PeerMessage::BlockProposal(Box::new(block1)),
            ];

            for msg in msgs {
                for cli in [reject_all.clone(), not_whitelisted.clone()] {
                    let TestSetup {
                        peer_broadcast_tx,
                        mut peer_loop_handler,
                        mut to_main_rx,
                        from_main_rx,
                        mut peer_state,
                        to_main_tx,
                        ..
                    } = genesis_setup(cli).await;

                    let mock = Mock::new(vec![
                        Action::Read(msg.clone()),
                        Action::Read(PeerMessage::Bye),
                    ]);
                    peer_loop_handler
                        .run(mock, from_main_rx, &mut peer_state)
                        .await
                        .unwrap();

                    assert_eq!(
                        TryRecvError::Empty,
                        to_main_rx.try_recv().unwrap_err(),
                        "No message to main on rejected proposal"
                    );

                    drop(to_main_tx);
                    drop(peer_broadcast_tx);
                }
            }
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn accept_block_proposal_height_one() {
            // Node knows genesis block, receives a block proposal for block 1
            // and must accept this. Verify that main loop is informed of block
            // proposal. Even though node is composing, proposal must still be
            // accepted since foreign proposals are not ignored.
            let not_composer = cli_args::Args::default_with_network(Network::Testnet(42));
            let composer = cli_args::Args {
                compose: true,
                tx_proving_capability: Some(TxProvingCapability::SingleProof),
                network: Network::Testnet(42),
                ..Default::default()
            };

            for cli in [not_composer, composer] {
                let TestSetup {
                    peer_broadcast_tx,
                    mut peer_loop_handler,
                    mut to_main_rx,
                    from_main_rx,
                    mut peer_state,
                    to_main_tx,
                    genesis_block,
                } = genesis_setup(cli).await;
                let block1 = fake_valid_block_for_tests(
                    &peer_loop_handler.global_state_lock,
                    StdRng::seed_from_u64(5550001).random(),
                )
                .await;

                let mock = Mock::new(vec![
                    Action::Read(PeerMessage::BlockProposal(Box::new(block1))),
                    Action::Read(PeerMessage::Bye),
                ]);
                peer_loop_handler
                    .run(mock, from_main_rx, &mut peer_state)
                    .await
                    .unwrap();

                match to_main_rx.try_recv().unwrap() {
                    PeerTaskToMain::BlockProposal(block) => {
                        assert_eq!(genesis_block.hash(), block.header().prev_block_digest);
                    }
                    _ => panic!("Expected main loop to be informed of block proposal"),
                };

                drop(to_main_tx);
                drop(peer_broadcast_tx);
            }
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn retired_block_proposal_is_ignored_without_verification() {
            use neptune_consensus::transaction::announcement::Announcement;
            use neptune_consensus::transaction::transaction_kernel::TransactionKernelModifier;

            let TestSetup {
                peer_broadcast_tx,
                mut peer_loop_handler,
                mut to_main_rx,
                from_main_rx,
                mut peer_state,
                to_main_tx,
                genesis_block: _,
            } = genesis_setup(cli_args::Args::default_with_network(Network::Testnet(42))).await;
            let mut retired = fake_valid_block_for_tests(
                &peer_loop_handler.global_state_lock,
                StdRng::seed_from_u64(5550001).random(),
            )
            .await;
            retired.set_transaction_kernel(
                TransactionKernelModifier::default()
                    .announcements(vec![Announcement::retirement(
                        peer_loop_handler.now() - Timestamp::hours(1),
                    )])
                    .modify(retired.body().transaction_kernel.clone()),
            );

            let mock = Mock::new(vec![
                Action::Read(PeerMessage::BlockProposal(Box::new(retired))),
                Action::Read(PeerMessage::Bye),
            ]);
            peer_loop_handler
                .run(mock, from_main_rx, &mut peer_state)
                .await
                .unwrap();

            assert_eq!(Err(TryRecvError::Empty), to_main_rx.try_recv());
            let latest_punishment =
                peer_loop_handler
                    .global_state_lock
                    .peers()
                    .with_connected(|connected| {
                        connected[&peer_loop_handler.peer_id]
                            .standing()
                            .latest_punishment
                    });
            assert!(latest_punishment.is_none());

            drop(to_main_tx);
            drop(peer_broadcast_tx);
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn accept_block_proposal_notification_height_one() {
            // Node knows genesis block, receives a block proposal notification
            // for block 1 and must accept this by requesting the block
            // proposal from peer.
            let cli = cli_args::Args::default_with_network(Network::Testnet(42));
            let TestSetup {
                peer_broadcast_tx,
                mut peer_loop_handler,
                to_main_rx: _,
                from_main_rx,
                mut peer_state,
                to_main_tx,
                ..
            } = genesis_setup(cli).await;
            let block1 = fake_valid_block_for_tests(
                &peer_loop_handler.global_state_lock,
                StdRng::seed_from_u64(5550001).random(),
            )
            .await;

            let mock = Mock::new(vec![
                Action::Read(PeerMessage::BlockProposalNotification((&block1).into())),
                Action::Write(PeerMessage::BlockProposalRequest(
                    BlockProposalRequest::new(block1.body().mast_hash()),
                )),
                Action::Read(PeerMessage::Bye),
            ]);
            peer_loop_handler
                .run(mock, from_main_rx, &mut peer_state)
                .await
                .unwrap();

            drop(to_main_tx);
            drop(peer_broadcast_tx);
        }
    }

    /// Tests of the bookkeeping that keeps an object announced by many peers
    /// from being requested from all of them.
    mod pending_requests {
        use std::time::Duration;

        use neptune_consensus::transaction::transaction_kernel::TransactionKernelModifier;
        use neptune_consensus::transaction::Transaction;
        use neptune_mempool::transaction_kernel_id::TransactionKernelId;
        use neptune_p2p::peer::link_tx_notification::LinkTxNotification;
        use neptune_p2p::peer::peer_info::pseudorandom_peer_id;

        use super::block_proposals::genesis_setup;
        use super::block_proposals::TestSetup;
        use super::*;
        use crate::state::pending_requests::HEDGE_DELAY;
        use crate::state::pending_requests::INBOUND_REQUEST_DELAY;
        use crate::state::pending_requests::TRANSACTION_REQUEST_TIMEOUT;
        use crate::tests::shared::blocks::fake_valid_successor_for_tests;

        /// A peer loop for another peer of the same node, at a mocked time.
        fn peer_loop_at(
            setup: &TestSetup,
            peer_number: u8,
            inbound: bool,
            now: Timestamp,
        ) -> PeerLoopHandler {
            let state = setup.peer_loop_handler.global_state_lock.clone();
            let address = get_dummy_socket_address(peer_number);
            PeerLoopHandler::with_mocked_time(
                setup.to_main_tx.clone(),
                state.clone(),
                pseudorandom_peer_id(&address),
                socketaddr_to_multiaddr(address),
                get_dummy_handshake_data_for_genesis(state.cli().network),
                inbound,
                now,
            )
        }

        /// A notification of a block proposal for height 1, and the request
        /// for that proposal.
        async fn proposal_announcement(setup: &TestSetup) -> (PeerMessage, PeerMessage) {
            let block1 = fake_valid_block_for_tests(
                &setup.peer_loop_handler.global_state_lock,
                StdRng::seed_from_u64(5550002).random(),
            )
            .await;
            (
                PeerMessage::BlockProposalNotification((&block1).into()),
                PeerMessage::BlockProposalRequest(BlockProposalRequest::new(
                    block1.body().mast_hash(),
                )),
            )
        }

        fn after(now: Timestamp, delay: Duration) -> Timestamp {
            now + Timestamp::millis(u64::try_from(delay.as_millis()).unwrap())
        }

        /// A notification with pow witness of the block of height 1, together
        /// with the block.
        async fn notification_with_witness(
            setup: &TestSetup,
        ) -> (Block, BlockHeaderWithBlockHashWitness) {
            let block1 = fake_valid_block_for_tests(
                &setup.peer_loop_handler.global_state_lock,
                StdRng::seed_from_u64(5550004).random(),
            )
            .await;
            let with_witness = BlockHeaderWithBlockHashWitness::new(
                *block1.header(),
                HeaderToBlockHashWitness::from(&block1),
            );
            (block1, with_witness)
        }

        fn latest_punishment(setup: &TestSetup) -> Option<NegativePeerSanction> {
            setup
                .peer_loop_handler
                .global_state_lock
                .peers()
                .with_connected(|connected| {
                    connected[&setup.peer_loop_handler.peer_id]
                        .standing
                        .latest_punishment
                        .map(|(sanction, _)| sanction)
                })
        }

        #[apply(shared_tokio_runtime)]
        async fn notification_with_pow_witness_from_inbound_peer_is_requested_at_once() {
            let cli = cli_args::Args::default_with_network(Network::Testnet(42));
            let mut setup = genesis_setup(cli).await;
            let (block1, with_witness) = notification_with_witness(&setup).await;
            assert!(setup.peer_loop_handler.inbound_connection);

            let stream = Mock::new(vec![
                Action::Read(PeerMessage::BlockNotificationWithPowWitness(Box::new(
                    with_witness,
                ))),
                Action::Write(PeerMessage::BlockRequestByHeight(block1.header().height)),
                Action::Read(PeerMessage::Bye),
            ]);
            let from_main = setup.peer_broadcast_tx.subscribe();
            setup
                .peer_loop_handler
                .run(stream, from_main, &mut setup.peer_state)
                .await
                .unwrap();
            assert_eq!(None, latest_punishment(&setup));
        }

        #[apply(shared_tokio_runtime)]
        async fn verified_block_is_requested_from_second_announcer_after_hedge_delay() {
            let cli = cli_args::Args::default_with_network(Network::Testnet(42));
            let mut setup = genesis_setup(cli).await;
            let (block1, with_witness) = notification_with_witness(&setup).await;
            let notification = PeerMessage::BlockNotificationWithPowWitness(Box::new(with_witness));
            let request = PeerMessage::BlockRequestByHeight(block1.header().height);
            let now = Timestamp::now();
            setup.peer_loop_handler.mock_now = Some(now);
            let mut bob = peer_loop_at(&setup, 6, false, now);

            // Alice announces and is asked.
            let alice_stream = Mock::new(vec![
                Action::Read(notification.clone()),
                Action::Write(request.clone()),
                Action::Read(PeerMessage::Bye),
            ]);
            let alice_from_main = setup.peer_broadcast_tx.subscribe();
            setup
                .peer_loop_handler
                .run(alice_stream, alice_from_main, &mut setup.peer_state)
                .await
                .unwrap();

            // Bob announces the same block and is not asked yet.
            let bob_stream = Mock::new(vec![
                Action::Read(notification),
                Action::Read(PeerMessage::Bye),
            ]);
            let bob_from_main = setup.peer_broadcast_tx.subscribe();
            let height = setup.genesis_block.header().height;
            bob.run(
                bob_stream,
                bob_from_main,
                &mut MutablePeerState::new(height),
            )
            .await
            .unwrap();

            // Alice has not delivered within the hedge delay, so bob is asked
            // too.
            let mut bob_stream_later = Mock::new(vec![Action::Write(request)]);
            bob.mock_now = Some(after(now, HEDGE_DELAY));
            bob.request_due_objects(&mut bob_stream_later)
                .await
                .unwrap();
            assert!(bob_stream_later.is_done());
            assert_eq!(None, latest_punishment(&setup));
        }

        #[apply(shared_tokio_runtime)]
        async fn legacy_block_notification_from_inbound_peer_waits() {
            let cli = cli_args::Args::default_with_network(Network::Testnet(42));
            let mut setup = genesis_setup(cli).await;
            let (block1, _) = notification_with_witness(&setup).await;
            let height = block1.header().height;
            let now = Timestamp::now();
            setup.peer_loop_handler.mock_now = Some(now);
            setup.peer_loop_handler.peer_handshake_data.version =
                VersionString::new_from_str("0.19.0");

            let stream = Mock::new(vec![
                Action::Read(PeerMessage::BlockNotification((&block1).into())),
                Action::Read(PeerMessage::Bye),
            ]);
            let from_main = setup.peer_broadcast_tx.subscribe();
            setup
                .peer_loop_handler
                .run(stream, from_main, &mut setup.peer_state)
                .await
                .unwrap();

            let mut stream_later = Mock::new(vec![Action::Write(
                PeerMessage::BlockRequestByHeight(height),
            )]);
            setup.peer_loop_handler.mock_now = Some(after(now, INBOUND_REQUEST_DELAY));
            setup
                .peer_loop_handler
                .request_due_objects(&mut stream_later)
                .await
                .unwrap();
            assert!(stream_later.is_done());
            assert_eq!(None, latest_punishment(&setup));
        }

        #[apply(shared_tokio_runtime)]
        async fn notification_with_insufficient_pow_is_punished() {
            let cli = cli_args::Args::default_with_network(Network::Testnet(42));
            let mut setup = genesis_setup(cli).await;
            let (_, mut with_witness) = notification_with_witness(&setup).await;
            let target = with_witness.header().difficulty.target();
            while with_witness.hash() <= target {
                with_witness.header_mut().pow.nonce = rand::random();
            }
            let announced = (with_witness.header().height, with_witness.hash());

            let stream = Mock::new(vec![
                Action::Read(PeerMessage::BlockNotificationWithPowWitness(Box::new(
                    with_witness,
                ))),
                Action::Read(PeerMessage::Bye),
            ]);
            let from_main = setup.peer_broadcast_tx.subscribe();
            setup
                .peer_loop_handler
                .run(stream, from_main, &mut setup.peer_state)
                .await
                .unwrap();
            assert_eq!(
                Some(NegativePeerSanction::InvalidBlock(announced)),
                latest_punishment(&setup)
            );
        }

        #[apply(shared_tokio_runtime)]
        async fn notification_with_pow_witness_for_unknown_parent_is_requested_unverified() {
            let cli = cli_args::Args::default_with_network(Network::Testnet(42));
            let mut setup = genesis_setup(cli).await;
            let (block1, _) = notification_with_witness(&setup).await;
            let block2 = fake_valid_successor_for_tests(
                &block1,
                block1.header().timestamp + Timestamp::hours(1),
                StdRng::seed_from_u64(5550005).random(),
                Network::Testnet(42),
            )
            .await;
            let with_witness = BlockHeaderWithBlockHashWitness::new(
                *block2.header(),
                HeaderToBlockHashWitness::from(&block2),
            );
            let now = Timestamp::now();
            setup.peer_loop_handler.mock_now = Some(now);

            // Block 1 is unknown, so the notification cannot be verified and
            // the inbound peer is asked only after the delay.
            let stream = Mock::new(vec![
                Action::Read(PeerMessage::BlockNotificationWithPowWitness(Box::new(
                    with_witness,
                ))),
                Action::Read(PeerMessage::Bye),
            ]);
            let from_main = setup.peer_broadcast_tx.subscribe();
            setup
                .peer_loop_handler
                .run(stream, from_main, &mut setup.peer_state)
                .await
                .unwrap();
            assert_eq!(None, latest_punishment(&setup));

            let mut stream_later = Mock::new(vec![Action::Write(
                PeerMessage::BlockRequestByHeight(block2.header().height),
            )]);
            setup.peer_loop_handler.mock_now = Some(after(now, INBOUND_REQUEST_DELAY));
            setup
                .peer_loop_handler
                .request_due_objects(&mut stream_later)
                .await
                .unwrap();
            assert!(stream_later.is_done());
        }

        #[apply(shared_tokio_runtime)]
        async fn legacy_block_notification_from_new_peer_is_unwanted() {
            let cli = cli_args::Args::default_with_network(Network::Testnet(42));
            let mut setup = genesis_setup(cli).await;
            let (block1, _) = notification_with_witness(&setup).await;
            setup.peer_loop_handler.peer_handshake_data.version =
                VersionString::new_from_str("0.19.1");

            let stream = Mock::new(vec![
                Action::Read(PeerMessage::BlockNotification((&block1).into())),
                Action::Read(PeerMessage::Bye),
            ]);
            let from_main = setup.peer_broadcast_tx.subscribe();
            setup
                .peer_loop_handler
                .run(stream, from_main, &mut setup.peer_state)
                .await
                .unwrap();
            assert_eq!(
                Some(NegativePeerSanction::UnwantedMessage),
                latest_punishment(&setup)
            );
            assert!(setup
                .peer_loop_handler
                .global_state_lock
                .pending_requests()
                .due_requests(setup.peer_loop_handler.peer_id, SystemTime::now())
                .is_empty());
        }

        #[apply(shared_tokio_runtime)]
        async fn new_blocks_are_notified_with_pow_witness_to_new_peers_only() {
            let cli = cli_args::Args::default_with_network(Network::Testnet(42));
            let mut setup = genesis_setup(cli).await;
            let (block1, with_witness) = notification_with_witness(&setup).await;
            let genesis = &setup.genesis_block;
            let genesis_with_witness = BlockHeaderWithBlockHashWitness::new(
                *genesis.header(),
                HeaderToBlockHashWitness::from(genesis),
            );

            for (version, expected, expected_on_request) in [
                (
                    "0.19.0",
                    PeerMessage::BlockNotification((&block1).into()),
                    PeerMessage::BlockNotification(genesis.into()),
                ),
                (
                    "0.19.1",
                    PeerMessage::BlockNotificationWithPowWitness(Box::new(with_witness.clone())),
                    PeerMessage::BlockNotificationWithPowWitness(Box::new(
                        genesis_with_witness.clone(),
                    )),
                ),
            ] {
                setup.peer_loop_handler.peer_handshake_data.version =
                    VersionString::new_from_str(version);
                let mut peer_state = MutablePeerState::new(genesis.header().height);

                // A new block from main
                let mut stream = Mock::new(vec![Action::Write(expected)]);
                setup
                    .peer_loop_handler
                    .handle_main_task_message(
                        MainToPeerTask::Block(Box::new(block1.clone())),
                        &mut stream,
                        &mut peer_state,
                    )
                    .await
                    .unwrap();
                assert!(stream.is_done(), "version {version}");

                // The peer asks for the tip, which is still genesis
                let mut request_stream = Mock::new(vec![Action::Write(expected_on_request)]);
                setup
                    .peer_loop_handler
                    .handle_peer_message(
                        PeerMessage::BlockNotificationRequest,
                        &mut request_stream,
                        &mut peer_state,
                    )
                    .await
                    .unwrap();
                assert!(request_stream.is_done(), "version {version} on request");
            }
        }

        #[apply(shared_tokio_runtime)]
        async fn proposal_notification_request_is_answered_from_the_proposal() {
            let cli = cli_args::Args::default_with_network(Network::Testnet(42));
            let mut setup = genesis_setup(cli).await;
            let mut peer_state = MutablePeerState::new(setup.genesis_block.header().height);
            let request = PeerMessage::BlockProposalNotificationRequest;

            // Nothing to announce without a proposal.
            let mut silent_stream = Mock::new(vec![]);
            setup
                .peer_loop_handler
                .handle_peer_message(request.clone(), &mut silent_stream, &mut peer_state)
                .await
                .unwrap();
            assert!(silent_stream.is_done());

            let block1 = fake_valid_block_for_tests(
                &setup.peer_loop_handler.global_state_lock,
                StdRng::seed_from_u64(5550002).random(),
            )
            .await;
            let notification = PeerMessage::BlockProposalNotification((&block1).into());
            setup
                .peer_loop_handler
                .global_state_lock
                .lock_guard_mut()
                .await
                .mining_state
                .block_proposal =
                crate::state::mining::block_proposal::BlockProposal::ForeignComposition(block1);

            let mut stream = Mock::new(vec![Action::Write(notification)]);
            setup
                .peer_loop_handler
                .handle_peer_message(request.clone(), &mut stream, &mut peer_state)
                .await
                .unwrap();
            assert!(stream.is_done());

            // A secret composer keeps its proposal to itself.
            setup
                .peer_loop_handler
                .global_state_lock
                .set_cli(cli_args::Args {
                    secret_compositions: true,
                    ..cli_args::Args::default_with_network(Network::Testnet(42))
                })
                .await;
            let mut secret_stream = Mock::new(vec![]);
            setup
                .peer_loop_handler
                .handle_peer_message(request, &mut secret_stream, &mut peer_state)
                .await
                .unwrap();
            assert!(secret_stream.is_done());
        }

        #[apply(shared_tokio_runtime)]
        async fn stalled_announcer_is_punished() {
            let cli = cli_args::Args::default_with_network(Network::Testnet(42));
            let mut setup = genesis_setup(cli).await;
            // The node's registered peer is asked without delay.
            setup.peer_loop_handler.inbound_connection = false;
            let (notification, request) = proposal_announcement(&setup).await;
            let height = setup.genesis_block.header().height;
            let now = Timestamp::now();
            let mut bob = peer_loop_at(&setup, 6, false, now);

            // Alice, the node's registered peer, announces and is asked.
            setup.peer_loop_handler.mock_now = Some(now);
            let alice_stream = Mock::new(vec![
                Action::Read(notification.clone()),
                Action::Write(request.clone()),
                Action::Read(PeerMessage::Bye),
            ]);
            let alice_from_main = setup.peer_broadcast_tx.subscribe();
            setup
                .peer_loop_handler
                .run(
                    alice_stream,
                    alice_from_main,
                    &mut MutablePeerState::new(height),
                )
                .await
                .unwrap();

            // Bob announces too, and takes over once alice's request is stale.
            let bob_stream = Mock::new(vec![
                Action::Read(notification),
                Action::Read(PeerMessage::Bye),
            ]);
            let bob_from_main = setup.peer_broadcast_tx.subscribe();
            bob.run(
                bob_stream,
                bob_from_main,
                &mut MutablePeerState::new(height),
            )
            .await
            .unwrap();
            let mut bob_stream_later = Mock::new(vec![Action::Write(request)]);
            bob.mock_now = Some(after(now, BLOCK_REQUEST_TIMEOUT));
            bob.request_due_objects(&mut bob_stream_later)
                .await
                .unwrap();
            assert!(bob_stream_later.is_done());

            // Alice's standing takes the hit on her loop's next round.
            setup.peer_loop_handler.mock_now = bob.mock_now;
            setup
                .peer_loop_handler
                .request_due_objects(&mut Mock::new(vec![]))
                .await
                .unwrap();
            let alice_standing = setup
                .peer_loop_handler
                .global_state_lock
                .peers()
                .with_connected(|connected| connected[&setup.peer_loop_handler.peer_id].standing);
            assert_eq!(
                Some(NegativePeerSanction::StalledRequest),
                alice_standing
                    .latest_punishment
                    .map(|(sanction, _)| sanction)
            );
        }

        #[apply(shared_tokio_runtime)]
        async fn invalid_delivery_leaves_the_request_to_the_fallback() {
            let cli = cli_args::Args::default_with_network(Network::Testnet(42));
            let mut setup = genesis_setup(cli).await;
            // The node's registered peer is asked without delay.
            setup.peer_loop_handler.inbound_connection = false;
            let block1 = fake_valid_block_for_tests(
                &setup.peer_loop_handler.global_state_lock,
                StdRng::seed_from_u64(5550003).random(),
            )
            .await;
            let notification = PeerMessage::BlockProposalNotification((&block1).into());
            let request = PeerMessage::BlockProposalRequest(BlockProposalRequest::new(
                block1.body().mast_hash(),
            ));
            let mut corrupted = block1;
            corrupted.set_header_height(BlockHeight::from(2u64));
            let height = setup.genesis_block.header().height;
            let now = Timestamp::now();
            let mut bob = peer_loop_at(&setup, 6, false, now);

            // Alice, the node's registered peer, announces the proposal, is
            // asked, and delivers it with a corrupted header.
            setup.peer_loop_handler.mock_now = Some(now);
            let alice_stream = Mock::new(vec![
                Action::Read(notification.clone()),
                Action::Write(request.clone()),
                Action::Read(PeerMessage::BlockProposal(Box::new(corrupted))),
                Action::Read(PeerMessage::Bye),
            ]);
            let alice_from_main = setup.peer_broadcast_tx.subscribe();
            setup
                .peer_loop_handler
                .run(
                    alice_stream,
                    alice_from_main,
                    &mut MutablePeerState::new(height),
                )
                .await
                .unwrap();

            // Bob announces too, and takes over once alice's request is stale.
            let bob_stream = Mock::new(vec![
                Action::Read(notification),
                Action::Read(PeerMessage::Bye),
            ]);
            let bob_from_main = setup.peer_broadcast_tx.subscribe();
            bob.run(
                bob_stream,
                bob_from_main,
                &mut MutablePeerState::new(height),
            )
            .await
            .unwrap();
            let mut bob_stream_later = Mock::new(vec![Action::Write(request)]);
            bob.mock_now = Some(after(now, BLOCK_REQUEST_TIMEOUT));
            bob.request_due_objects(&mut bob_stream_later)
                .await
                .unwrap();
            assert!(bob_stream_later.is_done());
        }

        #[apply(shared_tokio_runtime)]
        async fn second_announcer_is_asked_only_after_the_first_stalls() {
            let cli = cli_args::Args::default_with_network(Network::Testnet(42));
            let setup = genesis_setup(cli).await;
            let (notification, request) = proposal_announcement(&setup).await;
            let height = setup.genesis_block.header().height;
            let now = Timestamp::now();
            let mut alice = peer_loop_at(&setup, 5, false, now);
            let mut bob = peer_loop_at(&setup, 6, false, now);

            // Alice announces first and is asked.
            let alice_stream = Mock::new(vec![
                Action::Read(notification.clone()),
                Action::Write(request.clone()),
                Action::Read(PeerMessage::Bye),
            ]);
            let alice_from_main = setup.peer_broadcast_tx.subscribe();
            alice
                .run(
                    alice_stream,
                    alice_from_main,
                    &mut MutablePeerState::new(height),
                )
                .await
                .unwrap();

            // Bob announces the same proposal and is not asked.
            let bob_stream = Mock::new(vec![
                Action::Read(notification),
                Action::Read(PeerMessage::Bye),
            ]);
            let bob_from_main = setup.peer_broadcast_tx.subscribe();
            bob.run(
                bob_stream,
                bob_from_main,
                &mut MutablePeerState::new(height),
            )
            .await
            .unwrap();

            // Alice does not deliver. Once her request is stale, Bob is asked.
            let mut bob_stream_later = Mock::new(vec![Action::Write(request)]);
            bob.request_due_objects(&mut bob_stream_later)
                .await
                .unwrap();
            assert!(!bob_stream_later.is_done(), "not asked before the timeout");
            bob.mock_now = Some(after(now, BLOCK_REQUEST_TIMEOUT));
            bob.request_due_objects(&mut bob_stream_later)
                .await
                .unwrap();
            assert!(bob_stream_later.is_done(), "asked after the timeout");
        }

        #[apply(shared_tokio_runtime)]
        async fn rejected_delivery_keeps_the_fallback_only_for_a_bad_proof() {
            for kernel_is_rejected in [false, true] {
                let cli = cli_args::Args::default_with_network(Network::Testnet(42));
                let mut setup = genesis_setup(cli).await;
                // The node's registered peer is asked without delay.
                setup.peer_loop_handler.inbound_connection = false;
                let height = setup.genesis_block.header().height;
                let now = Timestamp::now();
                let transaction = invalid_empty_single_proof_transaction();
                let coinbase = kernel_is_rejected.then_some(NativeCurrencyAmount::coins(1));
                let transaction = Transaction {
                    kernel: TransactionKernelModifier::default()
                        .mutator_set_hash(
                            setup
                                .genesis_block
                                .mutator_set_accumulator_after()
                                .unwrap()
                                .hash(),
                        )
                        .timestamp(now)
                        .coinbase(coinbase)
                        .modify(transaction.kernel),
                    proof: transaction.proof,
                };
                let notification: TransactionNotification = (&transaction).try_into().unwrap();
                let notification = PeerMessage::TransactionNotification(notification);
                let request = PeerMessage::TransactionRequest(transaction.kernel.txid());
                let mut bob = peer_loop_at(&setup, 6, false, now);

                // Alice, the node's registered peer, announces and is asked.
                setup.peer_loop_handler.mock_now = Some(now);
                let alice_stream = Mock::new(vec![
                    Action::Read(notification.clone()),
                    Action::Write(request.clone()),
                    Action::Read(PeerMessage::Bye),
                ]);
                let alice_from_main = setup.peer_broadcast_tx.subscribe();
                setup
                    .peer_loop_handler
                    .run(
                        alice_stream,
                        alice_from_main,
                        &mut MutablePeerState::new(height),
                    )
                    .await
                    .unwrap();

                // Bob announces too, and is not asked while Alice's request is
                // in flight.
                let bob_stream = Mock::new(vec![
                    Action::Read(notification),
                    Action::Read(PeerMessage::Bye),
                ]);
                let bob_from_main = setup.peer_broadcast_tx.subscribe();
                bob.run(
                    bob_stream,
                    bob_from_main,
                    &mut MutablePeerState::new(height),
                )
                .await
                .unwrap();

                // Alice delivers, and is punished since the delivery is rejected.
                let delivery_stream = Mock::new(vec![
                    Action::Read(PeerMessage::Transaction(Box::new(
                        (&transaction).try_into().unwrap(),
                    ))),
                    Action::Read(PeerMessage::Bye),
                ]);
                let delivery_from_main = setup.peer_broadcast_tx.subscribe();
                setup
                    .peer_loop_handler
                    .run(
                        delivery_stream,
                        delivery_from_main,
                        &mut MutablePeerState::new(height),
                    )
                    .await
                    .unwrap();

                let mut bob_stream_later = Mock::new(vec![Action::Write(request)]);
                bob.mock_now = Some(after(now, TRANSACTION_REQUEST_TIMEOUT));
                bob.request_due_objects(&mut bob_stream_later)
                    .await
                    .unwrap();
                assert_eq!(
                    !kernel_is_rejected,
                    bob_stream_later.is_done(),
                    "asked after the timeout only when a bad proof was delivered"
                );
            }
        }

        #[apply(shared_tokio_runtime)]
        async fn link_transaction_is_requested_from_one_announcer_at_a_time() {
            let cli = cli_args::Args::default_with_network(Network::Testnet(42));
            let setup = genesis_setup(cli).await;
            let height = setup.genesis_block.header().height;
            let mutator_set_hash = setup
                .genesis_block
                .mutator_set_accumulator_after()
                .unwrap()
                .hash();
            let txid = TransactionKernelId::default();
            let notification = PeerMessage::LinkTxNotification(LinkTxNotification {
                txid,
                mutator_set_hash,
                fee: NativeCurrencyAmount::coins(1),
                num_inputs: 1,
                num_outputs: 1,
                num_thruputs: 1,
            });
            let request = PeerMessage::LinkTxRequest(txid);
            let now = Timestamp::now();
            let mut alice = peer_loop_at(&setup, 5, false, now);
            let mut bob = peer_loop_at(&setup, 6, false, now);

            // Alice announces first and is asked.
            let alice_stream = Mock::new(vec![
                Action::Read(notification.clone()),
                Action::Write(request.clone()),
                Action::Read(PeerMessage::Bye),
            ]);
            let alice_from_main = setup.peer_broadcast_tx.subscribe();
            alice
                .run(
                    alice_stream,
                    alice_from_main,
                    &mut MutablePeerState::new(height),
                )
                .await
                .unwrap();

            // Bob announces the same link transaction and is not asked.
            let bob_stream = Mock::new(vec![
                Action::Read(notification),
                Action::Read(PeerMessage::Bye),
            ]);
            let bob_from_main = setup.peer_broadcast_tx.subscribe();
            bob.run(
                bob_stream,
                bob_from_main,
                &mut MutablePeerState::new(height),
            )
            .await
            .unwrap();

            // Alice does not deliver. Once her request is stale, Bob is asked.
            let mut bob_stream_later = Mock::new(vec![Action::Write(request)]);
            bob.request_due_objects(&mut bob_stream_later)
                .await
                .unwrap();
            assert!(!bob_stream_later.is_done(), "not asked before the timeout");
            bob.mock_now = Some(after(now, TRANSACTION_REQUEST_TIMEOUT));
            bob.request_due_objects(&mut bob_stream_later)
                .await
                .unwrap();
            assert!(bob_stream_later.is_done(), "asked after the timeout");
        }
    }

    mod tip_with_parent_accumulator {
        use neptune_consensus::block::block_validation_error::BlockValidationError;
        use neptune_p2p::peer::peer_info::pseudorandom_peer_id;

        use super::*;

        #[apply(shared_tokio_runtime)]
        async fn serves_the_tip_with_its_parents_accumulator() {
            let network = Network::Testnet(42);
            let mut rng = StdRng::seed_from_u64(5553002);
            let (
                peer_broadcast_tx,
                _from_main_rx,
                to_main_tx,
                _to_main_rx,
                _,
                _,
                mut state_lock,
                hsd,
            ) = get_test_genesis_setup(0, cli_args::Args::default_with_network(network))
                .await
                .unwrap();
            let genesis = Block::genesis(network);
            let peer_address = get_dummy_socket_address(0);
            let mut peer_loop_handler = PeerLoopHandler::new(
                to_main_tx,
                state_lock.clone(),
                pseudorandom_peer_id(&peer_address),
                socketaddr_to_multiaddr(peer_address),
                hsd,
                true,
            );

            // Genesis has no parent, so there is nothing to serve yet.
            let mock_at_genesis = Mock::new(vec![
                Action::Read(PeerMessage::TipWithParentAccumulatorRequest),
                Action::Read(PeerMessage::Bye),
            ]);
            peer_loop_handler
                .run(
                    mock_at_genesis,
                    peer_broadcast_tx.subscribe(),
                    &mut MutablePeerState::new(genesis.header().height),
                )
                .await
                .unwrap();

            let [block1, block2] = fake_valid_sequence_of_blocks_for_tests(
                &genesis,
                Timestamp::hours(1),
                rng.random(),
                network,
            )
            .await;
            state_lock.set_new_tip(block1.clone()).await.unwrap();
            state_lock.set_new_tip(block2.clone()).await.unwrap();

            let parent_accumulator = block1.mutator_set_accumulator_after().unwrap();
            assert_eq!(
                block2.body().transaction_kernel().mutator_set_hash,
                parent_accumulator.hash()
            );
            let now = block2.header().timestamp;
            let parent = block2
                .validate_tip(&parent_accumulator, now, network)
                .await
                .unwrap();
            assert!(block2.has_proof_of_work_against(network, parent.timestamp, parent.difficulty));
            // Another mutator set changes the claims the block must contain.
            assert_eq!(
                Err(BlockValidationError::AppendixMissingClaim),
                block2
                    .validate_tip(
                        &genesis.mutator_set_accumulator_after().unwrap(),
                        now,
                        network
                    )
                    .await
            );
            let response =
                PeerMessage::TipWithParentAccumulator(Box::new(BlockWithParentAccumulator {
                    block: block2.clone().try_into().unwrap(),
                    parent_accumulator,
                }));
            let mock_at_block2 = Mock::new(vec![
                Action::Read(PeerMessage::TipWithParentAccumulatorRequest),
                Action::Write(response),
                Action::Read(PeerMessage::Bye),
            ]);
            peer_loop_handler
                .run(
                    mock_at_block2,
                    peer_broadcast_tx.subscribe(),
                    &mut MutablePeerState::new(genesis.header().height),
                )
                .await
                .unwrap();

            // The parent's mutator set is still known after a reorganization.
            let [block2_prime] = fake_valid_sequence_of_blocks_for_tests(
                &block1,
                Timestamp::hours(1),
                rng.random(),
                network,
            )
            .await;
            assert_ne!(block2.hash(), block2_prime.hash());
            state_lock.set_new_tip(block2_prime.clone()).await.unwrap();
            let response_after_reorganization =
                PeerMessage::TipWithParentAccumulator(Box::new(BlockWithParentAccumulator {
                    block: block2_prime.try_into().unwrap(),
                    parent_accumulator: block1.mutator_set_accumulator_after().unwrap(),
                }));
            let mock_after_reorganization = Mock::new(vec![
                Action::Read(PeerMessage::TipWithParentAccumulatorRequest),
                Action::Write(response_after_reorganization),
                Action::Read(PeerMessage::Bye),
            ]);
            peer_loop_handler
                .run(
                    mock_after_reorganization,
                    peer_broadcast_tx.subscribe(),
                    &mut MutablePeerState::new(genesis.header().height),
                )
                .await
                .unwrap();
        }
    }

    mod tip_search {
        use neptune_primitives::difficulty_control::ProofOfWork;
        use num_traits::Zero;

        use super::block_proposals::genesis_setup;
        use super::block_proposals::TestSetup;
        use super::*;
        use crate::state::tip_search::TipCandidate;
        use crate::state::tip_search::TipSearch;

        const NETWORK: Network = Network::Testnet(42);

        /// A peer loop for an outgoing connection of a node at genesis that
        /// searches for a tip, and the first two blocks of a chain that the
        /// node does not know.
        async fn searching_node_and_foreign_chain() -> (TestSetup, [Block; 2]) {
            let mut setup = genesis_setup(cli_args::Args::default_with_network(NETWORK)).await;
            let blocks = fake_valid_sequence_of_blocks_for_tests(
                &setup.genesis_block,
                Timestamp::hours(1),
                StdRng::seed_from_u64(5554001).random(),
                NETWORK,
            )
            .await;
            setup.peer_loop_handler.inbound_connection = false;
            setup.peer_loop_handler.peer_handshake_data.extra_data =
                HandshakeData::extra_data(true, Some(0));
            setup.peer_loop_handler.mock_now = Some(blocks[1].header().timestamp);
            setup
                .peer_loop_handler
                .global_state_lock
                .lock_guard_mut()
                .await
                .net
                .tip_search = Some(TipSearch::new(2));

            (setup, blocks)
        }

        fn tip_with_parent_accumulator(tip: &Block, parent: &Block) -> PeerMessage {
            PeerMessage::TipWithParentAccumulator(Box::new(BlockWithParentAccumulator {
                block: tip.clone().try_into().unwrap(),
                parent_accumulator: parent.mutator_set_accumulator_after().unwrap(),
            }))
        }

        fn latest_punishment(handler: &PeerLoopHandler) -> Option<NegativePeerSanction> {
            handler
                .global_state_lock
                .peers()
                .with_connected(|connected| {
                    connected[&handler.peer_id]
                        .standing()
                        .latest_punishment
                        .map(|(sanction, _)| sanction)
                })
        }

        #[apply(shared_tokio_runtime)]
        async fn tip_is_requested_from_outgoing_peers_while_a_tip_is_searched_for() {
            let max_work = MAX_ARCHIVAL_MUTATOR_SET_WORK;
            for (is_searching, inbound, peer_version, mutator_set_work, expect_request) in [
                (true, false, "0.19.1", Some(0), true),
                (true, false, "0.19.1", Some(max_work), true),
                (true, false, "0.19.1", Some(max_work + 1), false),
                (true, false, "0.19.1", None, false),
                (true, false, "0.19.0", Some(0), false),
                (true, true, "0.19.1", Some(0), false),
                (false, false, "0.19.1", Some(0), false),
                (false, true, "0.19.1", Some(0), false),
            ] {
                let (mut setup, _) = searching_node_and_foreign_chain().await;
                let handler = &mut setup.peer_loop_handler;
                handler.inbound_connection = inbound;
                handler.peer_handshake_data.version = VersionString::new_from_str(peer_version);
                handler.peer_handshake_data.extra_data =
                    HandshakeData::extra_data(true, mutator_set_work);
                if !is_searching {
                    handler
                        .global_state_lock
                        .lock_guard_mut()
                        .await
                        .net
                        .tip_search = None;
                }

                let mut actions = vec![Action::Read(PeerMessage::Bye)];
                if expect_request {
                    actions.insert(
                        0,
                        Action::Write(PeerMessage::TipWithParentAccumulatorRequest),
                    );
                }
                handler
                    .run(
                        Mock::new(actions),
                        setup.from_main_rx,
                        &mut setup.peer_state,
                    )
                    .await
                    .unwrap();
                assert_eq!(expect_request, setup.peer_state.tip_requested);
            }
        }

        #[apply(shared_tokio_runtime)]
        async fn valid_tip_is_passed_to_main_loop_with_its_work_since_activation() {
            let (mut setup, [block1, block2]) = searching_node_and_foreign_chain().await;
            let mock = Mock::new(vec![
                Action::Write(PeerMessage::TipWithParentAccumulatorRequest),
                Action::Read(tip_with_parent_accumulator(&block2, &block1)),
                Action::Read(PeerMessage::Bye),
            ]);
            setup
                .peer_loop_handler
                .run(mock, setup.from_main_rx, &mut setup.peer_state)
                .await
                .unwrap();

            let expected = TipCandidate {
                parent_accumulator: block1.mutator_set_accumulator_after().unwrap(),
                work_since_activation: ProofOfWork::zero()
                    + block1.header().difficulty
                    + block2.header().difficulty,
                block: block2,
            };
            assert_eq!(
                PeerTaskToMain::TipCandidate(setup.peer_loop_handler.peer_id, Box::new(expected)),
                setup.to_main_rx.try_recv().unwrap()
            );
            assert_eq!(None, latest_punishment(&setup.peer_loop_handler));
            assert!(!setup.peer_state.tip_requested);
        }

        #[apply(shared_tokio_runtime)]
        async fn invalid_tip_is_sanctioned_and_not_passed_to_main_loop() {
            let (mut setup, [_, block2]) = searching_node_and_foreign_chain().await;

            // The accumulator is not that of the tip's parent.
            let genesis = setup.genesis_block.clone();
            let mock = Mock::new(vec![
                Action::Write(PeerMessage::TipWithParentAccumulatorRequest),
                Action::Read(tip_with_parent_accumulator(&block2, &genesis)),
                Action::Read(PeerMessage::Bye),
            ]);
            setup
                .peer_loop_handler
                .run(mock, setup.from_main_rx, &mut setup.peer_state)
                .await
                .unwrap();

            assert_eq!(Err(TryRecvError::Empty), setup.to_main_rx.try_recv());
            assert_eq!(
                Some(NegativePeerSanction::InvalidBlock((
                    block2.header().height,
                    block2.hash()
                ))),
                latest_punishment(&setup.peer_loop_handler)
            );
        }

        #[apply(shared_tokio_runtime)]
        async fn tip_that_was_not_requested_is_sanctioned_and_not_passed_to_main_loop() {
            let (mut setup, [block1, block2]) = searching_node_and_foreign_chain().await;

            // No request is sent on an incoming connection.
            setup.peer_loop_handler.inbound_connection = true;
            let mock = Mock::new(vec![
                Action::Read(tip_with_parent_accumulator(&block2, &block1)),
                Action::Read(PeerMessage::Bye),
            ]);
            setup
                .peer_loop_handler
                .run(mock, setup.from_main_rx, &mut setup.peer_state)
                .await
                .unwrap();

            assert_eq!(Err(TryRecvError::Empty), setup.to_main_rx.try_recv());
            assert_eq!(
                Some(NegativePeerSanction::UnwantedMessage),
                latest_punishment(&setup.peer_loop_handler)
            );
        }

        #[apply(shared_tokio_runtime)]
        async fn tip_is_requested_again_when_main_loop_restarts_the_search() {
            let (mut setup, [block1, block2]) = searching_node_and_foreign_chain().await;
            let answer = tip_with_parent_accumulator(&block2, &block1);
            let mut mock = Mock::new(vec![
                Action::Write(PeerMessage::TipWithParentAccumulatorRequest),
                Action::Read(answer),
                Action::Read(PeerMessage::Bye),
            ]);
            setup
                .peer_loop_handler
                .handle_main_task_message(
                    MainToPeerTask::RequestTip,
                    &mut mock,
                    &mut setup.peer_state,
                )
                .await
                .unwrap();
            assert!(setup.peer_state.tip_requested);
        }

        #[apply(shared_tokio_runtime)]
        async fn peer_that_did_not_answer_is_asked_again_when_it_announces_a_block() {
            for has_answered in [false, true] {
                let cli = cli_args::Args {
                    node_type: NodeType::Light,
                    ..cli_args::Args::default_with_network(NETWORK)
                };
                let (searching, [_, block2]) = searching_node_and_foreign_chain().await;
                let mut setup = genesis_setup(cli).await;
                let handler = &mut setup.peer_loop_handler;
                handler.inbound_connection = false;
                handler.peer_handshake_data = searching.peer_loop_handler.peer_handshake_data;
                handler
                    .global_state_lock
                    .lock_guard_mut()
                    .await
                    .net
                    .tip_search = Some(TipSearch::new(2));
                setup.peer_state.tip_requested = !has_answered;

                // The parent of the announced block is unknown.
                let threshold = handler.global_state_lock.cli().sync_mode_threshold;
                let mut far_ahead = block2;
                far_ahead.kernel_mut().header.height = BlockHeight::from(threshold as u64 + 1);
                let announcement = BlockHeaderWithBlockHashWitness::new(
                    *far_ahead.header(),
                    HeaderToBlockHashWitness::from(&far_ahead),
                );
                let mut actions = vec![];
                if !has_answered {
                    actions.push(Action::Write(PeerMessage::TipWithParentAccumulatorRequest));
                }
                let mut mock = Mock::new(actions);
                handler
                    .handle_peer_message(
                        PeerMessage::BlockNotificationWithPowWitness(Box::new(announcement)),
                        &mut mock,
                        &mut setup.peer_state,
                    )
                    .await
                    .unwrap();
                assert_eq!(!has_answered, setup.peer_state.tip_requested);
            }
        }

        #[apply(shared_tokio_runtime)]
        async fn main_loop_is_told_of_dropped_peer_while_a_tip_is_searched_for() {
            for is_searching in [true, false] {
                let (mut setup, _) = searching_node_and_foreign_chain().await;
                let handler = &setup.peer_loop_handler;
                let mut state_lock = handler.global_state_lock.clone();
                if !is_searching {
                    state_lock.lock_guard_mut().await.net.tip_search = None;
                }
                close_peer_connected_callback(
                    state_lock,
                    handler.peer_address.clone(),
                    &handler.to_main_tx,
                )
                .await;

                let expected = is_searching.then_some(PeerTaskToMain::DroppedPeer(handler.peer_id));
                assert_eq!(expected, setup.to_main_rx.try_recv().ok());
            }
        }

        #[apply(shared_tokio_runtime)]
        async fn second_tip_for_one_request_is_sanctioned() {
            let (mut setup, [block1, block2]) = searching_node_and_foreign_chain().await;
            let response = tip_with_parent_accumulator(&block2, &block1);
            let mock = Mock::new(vec![
                Action::Write(PeerMessage::TipWithParentAccumulatorRequest),
                Action::Read(response.clone()),
                Action::Read(response),
                Action::Read(PeerMessage::Bye),
            ]);
            setup
                .peer_loop_handler
                .run(mock, setup.from_main_rx, &mut setup.peer_state)
                .await
                .unwrap();

            assert!(setup.to_main_rx.try_recv().is_ok());
            assert_eq!(Err(TryRecvError::Empty), setup.to_main_rx.try_recv());
            assert_eq!(
                Some(NegativePeerSanction::UnwantedMessage),
                latest_punishment(&setup.peer_loop_handler)
            );
        }

        #[apply(shared_tokio_runtime)]
        async fn requested_tip_is_ignored_when_no_tip_is_searched_for_anymore() {
            let (mut setup, [block1, block2]) = searching_node_and_foreign_chain().await;
            let handler = &mut setup.peer_loop_handler;
            handler
                .global_state_lock
                .lock_guard_mut()
                .await
                .net
                .tip_search = None;
            setup.peer_state.tip_requested = true;

            let mock = Mock::new(vec![
                Action::Read(tip_with_parent_accumulator(&block2, &block1)),
                Action::Read(PeerMessage::Bye),
            ]);
            handler
                .run(mock, setup.from_main_rx, &mut setup.peer_state)
                .await
                .unwrap();

            assert_eq!(Err(TryRecvError::Empty), setup.to_main_rx.try_recv());
            assert_eq!(None, latest_punishment(&setup.peer_loop_handler));
        }
    }

    mod blocks_without_block_history {
        use neptune_consensus::block::BlockProof;
        use neptune_consensus::transaction::validity::neptune_proof::NeptuneProof;
        use neptune_mempool::recent_mutator_sets::MAX_NUM_ANCESTORS;

        use super::block_proposals::genesis_setup;
        use super::block_proposals::TestSetup;
        use super::*;
        use crate::state::light_state_catch_up::LightStateCatchUp;
        use crate::tests::shared::blocks::fake_valid_sequence_of_blocks_for_tests_dyn;

        const NETWORK: Network = Network::Testnet(42);

        /// The given number of valid blocks on top of the predecessor.
        async fn valid_blocks(predecessor: &Block, num_blocks: usize, seed: u64) -> Vec<Block> {
            let mut rng = StdRng::seed_from_u64(seed);
            fake_valid_sequence_of_blocks_for_tests_dyn(
                predecessor,
                Timestamp::hours(1),
                (0..num_blocks).map(|_| rng.random()).collect(),
                NETWORK,
            )
            .await
        }

        /// The peer loop of a light node that followed the blocks from genesis.
        async fn light_node_at(network: Network, blocks: &[Block]) -> TestSetup {
            let cli = cli_args::Args {
                node_type: NodeType::Light,
                ..cli_args::Args::default_with_network(network)
            };
            let mut setup = genesis_setup(cli).await;
            for block in blocks {
                setup
                    .peer_loop_handler
                    .global_state_lock
                    .set_new_tip(block.clone())
                    .await
                    .unwrap();
            }
            let genesis_timestamp = setup.genesis_block.header().timestamp;
            setup.peer_loop_handler.mock_now = Some(genesis_timestamp + Timestamp::days(30));

            setup
        }

        fn received(block: &Block) -> Action<PeerMessage> {
            let block = block.clone().try_into().unwrap();
            Action::Read(PeerMessage::Block(Box::new(block)))
        }

        fn request_for(block: &Block) -> Action<PeerMessage> {
            Action::Write(PeerMessage::BlockRequestByHash(block.hash()))
        }

        /// Run the peer loop through the actions, and return what it sent to
        /// the main loop, if anything, and the change to the peer's standing.
        async fn run(
            setup: &mut TestSetup,
            mut actions: Vec<Action<PeerMessage>>,
        ) -> (Option<PeerTaskToMain>, Option<NegativePeerSanction>) {
            actions.push(Action::Read(PeerMessage::Bye));
            setup
                .peer_loop_handler
                .run(
                    Mock::new(actions),
                    setup.peer_broadcast_tx.subscribe(),
                    &mut setup.peer_state,
                )
                .await
                .unwrap();

            let handler = &setup.peer_loop_handler;
            let punishment = handler
                .global_state_lock
                .peers()
                .with_connected(|connected| {
                    connected[&handler.peer_id]
                        .standing()
                        .latest_punishment
                        .map(|(sanction, _)| sanction)
                });
            (setup.to_main_rx.try_recv().ok(), punishment)
        }

        #[apply(shared_tokio_runtime)]
        async fn no_sync_challenge_is_issued_for_a_block_far_ahead() {
            use neptune_consensus::block::test_helpers::invalid_empty_block;

            let mut setup = light_node_at(NETWORK, &[]).await;
            let threshold = setup
                .peer_loop_handler
                .global_state_lock
                .cli()
                .sync_mode_threshold;
            let mut far_ahead = invalid_empty_block(&setup.genesis_block, NETWORK);
            far_ahead.kernel_mut().header.height = BlockHeight::from(threshold as u64 + 1);

            // A peer of this version announces blocks without proof of work.
            setup.peer_loop_handler.peer_handshake_data.version =
                VersionString::new_from_str("0.19.0");
            let notification = PeerMessage::BlockNotification((&far_ahead).into());
            let actions = vec![Action::Read(notification)];
            assert_eq!((None, None), run(&mut setup, actions).await);
        }

        /// A light node at the first block of a chain, and the chain, whose last
        /// block is so far ahead that the node must catch up.
        async fn light_node_far_behind() -> (TestSetup, Vec<Block>) {
            const THRESHOLD: usize = 10;
            let blocks = valid_blocks(&Block::genesis(NETWORK), THRESHOLD + 2, 5559001).await;
            let cli = cli_args::Args {
                node_type: NodeType::Light,
                sync_mode_threshold: THRESHOLD,
                ..cli_args::Args::default_with_network(NETWORK)
            };
            let mut setup = genesis_setup(cli).await;
            let handler = &mut setup.peer_loop_handler;
            let state_lock = &mut handler.global_state_lock;
            state_lock.set_new_tip(blocks[0].clone()).await.unwrap();
            let genesis_timestamp = setup.genesis_block.header().timestamp;
            handler.mock_now = Some(genesis_timestamp + Timestamp::days(30));

            (setup, blocks)
        }

        fn anchor_at(tip: &Block) -> MmrAccumulator {
            let mut anchor = tip.body().block_mmr_accumulator.clone();
            anchor.append(tip.hash());
            anchor
        }

        /// Let the node catch up with the peer, whose tip is the given block.
        async fn catch_up_with_peer(setup: &mut TestSetup, tip: &Block) {
            let handler = &mut setup.peer_loop_handler;
            handler
                .global_state_lock
                .lock_guard_mut()
                .await
                .net
                .light_state_catch_up = Some(LightStateCatchUp {
                peer: handler.peer_id,
                anchor: anchor_at(tip),
                requested_at: handler.now(),
            });
        }

        /// The last blocks of the chain, starting with the one of given index,
        /// as an archival node serves them.
        async fn batch(chain: &[Block], start: usize) -> Vec<(TransferBlock, MmrMembershipProof)> {
            let mut server = genesis_setup(cli_args::Args::default_with_network(NETWORK)).await;
            let state_lock = &mut server.peer_loop_handler.global_state_lock;
            for block in chain {
                state_lock.set_new_tip(block.clone()).await.unwrap();
            }
            let state = state_lock.lock_guard().await;
            let anchor = anchor_at(chain.last().unwrap());
            let blocks = chain[start..].to_vec();
            PeerLoopHandler::anchor_authenticated_block_response(&state, blocks, &anchor)
                .await
                .unwrap()
        }

        #[apply(shared_tokio_runtime)]
        async fn node_far_behind_requests_tip_and_passes_it_to_main_loop() {
            let (mut setup, blocks) = light_node_far_behind().await;
            let [.., parent, tip] = blocks.as_slice() else {
                unreachable!()
            };
            let announcement = BlockHeaderWithBlockHashWitness::new(
                *tip.header(),
                HeaderToBlockHashWitness::from(tip),
            );
            let announcement = Action::Read(PeerMessage::BlockNotificationWithPowWitness(
                Box::new(announcement),
            ));
            let actions = vec![
                announcement.clone(),
                Action::Write(PeerMessage::TipWithParentAccumulatorRequest),
                Action::Read(PeerMessage::TipWithParentAccumulator(Box::new(
                    BlockWithParentAccumulator {
                        block: tip.clone().try_into().unwrap(),
                        parent_accumulator: parent.mutator_set_accumulator_after().unwrap(),
                    },
                ))),
            ];
            let (sent, punishment) = run(&mut setup, actions).await;
            let Some(PeerTaskToMain::TipCandidate(_, candidate)) = sent else {
                panic!("Expected the peer's tip");
            };
            assert_eq!(tip, &candidate.block);
            assert_eq!(None, punishment);

            // Once the node is catching up, no more tips are requested.
            catch_up_with_peer(&mut setup, tip).await;
            assert_eq!((None, None), run(&mut setup, vec![announcement]).await);
        }

        #[apply(shared_tokio_runtime)]
        async fn blocks_to_catch_up_are_passed_to_main_loop() {
            let (mut setup, blocks) = light_node_far_behind().await;
            catch_up_with_peer(&mut setup, blocks.last().unwrap()).await;

            let response = PeerMessage::BlockResponseBatch(batch(&blocks, 1).await);
            let (sent, punishment) = run(&mut setup, vec![Action::Read(response)]).await;
            assert_eq!(Some(PeerTaskToMain::NewBlocks(blocks[1..].to_vec())), sent);
            assert_eq!(None, punishment);
        }

        #[apply(shared_tokio_runtime)]
        async fn bad_blocks_to_catch_up_are_sanctioned_and_not_passed_to_main_loop() {
            let (_, blocks) = light_node_far_behind().await;
            let good = batch(&blocks, 1).await;

            let mut gap = good.clone();
            gap.remove(3);
            let mut wrong_path = good.clone();
            wrong_path[3].1 = good[4].1.clone();
            let mut tampered = good.clone();
            tampered[3].0.header.timestamp += Timestamp::millis(1);
            let last = good.last().unwrap().clone();

            let not_authentic = NegativePeerSanction::InvalidBlockMmrAuthentication;
            let not_connected = NegativePeerSanction::BatchBlocksInvalidStartHeight;
            let not_requested = NegativePeerSanction::ReceivedBatchBlocksOutsideOfSync;
            for (response, is_from_requested_peer, sanction) in [
                (gap, true, not_authentic),
                (wrong_path, true, not_authentic),
                (tampered, true, not_authentic),
                (vec![last], true, not_connected),
                (good, false, not_requested),
            ] {
                let (mut setup, _) = light_node_far_behind().await;
                catch_up_with_peer(&mut setup, blocks.last().unwrap()).await;
                if !is_from_requested_peer {
                    let state_lock = &mut setup.peer_loop_handler.global_state_lock;
                    let mut state = state_lock.lock_guard_mut().await;
                    state.net.light_state_catch_up.as_mut().unwrap().peer = PeerId::random();
                }
                let response = Action::Read(PeerMessage::BlockResponseBatch(response));
                assert_eq!(
                    (None, Some(sanction)),
                    run(&mut setup, vec![response]).await
                );
            }
        }

        #[apply(shared_tokio_runtime)]
        async fn main_loop_is_told_when_blocks_to_catch_up_have_too_little_work() {
            let (_, blocks) = light_node_far_behind().await;
            let genesis = Block::genesis(NETWORK);
            let own_chain = valid_blocks(&genesis, 3, 5559002).await;
            let peer_chain = batch(&blocks, 0).await;
            for num_received in 1..=4 {
                let mut setup = light_node_at(NETWORK, &own_chain).await;
                catch_up_with_peer(&mut setup, blocks.last().unwrap()).await;
                let response = peer_chain[..num_received].to_vec();
                let response = Action::Read(PeerMessage::BlockResponseBatch(response));
                let expected = if num_received <= own_chain.len() {
                    PeerTaskToMain::CannotConnectToTipOf(setup.peer_loop_handler.peer_id)
                } else {
                    PeerTaskToMain::NewBlocks(blocks[..num_received].to_vec())
                };
                assert_eq!(
                    (Some(expected), None),
                    run(&mut setup, vec![response]).await
                );
            }

            // Nothing is wrong if the blocks were received from another peer too.
            for num_received in 1..=3 {
                let mut setup = light_node_at(NETWORK, &blocks[..3]).await;
                catch_up_with_peer(&mut setup, blocks.last().unwrap()).await;
                let response = peer_chain[..num_received].to_vec();
                let response = Action::Read(PeerMessage::BlockResponseBatch(response));
                assert_eq!((None, None), run(&mut setup, vec![response]).await);
            }
        }

        #[apply(shared_tokio_runtime)]
        async fn main_loop_is_told_of_a_fork_with_more_work_below_the_recent_tips() {
            let genesis = Block::genesis(NETWORK);
            let num_own = MAX_NUM_ANCESTORS + 1;
            let own_chain = valid_blocks(&genesis, num_own, 5559003).await;
            let fork = valid_blocks(&genesis, num_own + 1, 5559004).await;
            for (num_blocks, has_more_work) in [(num_own, false), (num_own + 1, true)] {
                let mut setup = light_node_at(NETWORK, &own_chain).await;
                let (last, ancestors) = fork[..num_blocks].split_last().unwrap();
                let mut actions = vec![received(last)];
                for ancestor in ancestors.iter().rev() {
                    actions.extend([request_for(ancestor), received(ancestor)]);
                }
                let peer_id = setup.peer_loop_handler.peer_id;
                let expected =
                    has_more_work.then_some(PeerTaskToMain::CannotConnectToTipOf(peer_id));
                assert_eq!((expected, None), run(&mut setup, actions).await);
                assert!(setup.peer_state.fork_reconciliation_blocks.is_empty());
            }

            // A block that only claims to have more work has no effect.
            let mut setup = light_node_at(NETWORK, &own_chain).await;
            let mut unvalidated = fork[0].clone();
            unvalidated.kernel_mut().header.cumulative_proof_of_work =
                fork[num_own].header().cumulative_proof_of_work;
            let actions = vec![received(&unvalidated)];
            assert_eq!((None, None), run(&mut setup, actions).await);
        }

        #[apply(shared_tokio_runtime)]
        async fn main_loop_is_told_when_peer_cannot_provide_blocks_to_catch_up() {
            for is_catching_up in [true, false] {
                let (mut setup, blocks) = light_node_far_behind().await;
                if is_catching_up {
                    catch_up_with_peer(&mut setup, blocks.last().unwrap()).await;
                }
                let refusal = Action::Read(PeerMessage::UnableToSatisfyBatchRequest);
                let peer_id = setup.peer_loop_handler.peer_id;
                let expected =
                    is_catching_up.then_some(PeerTaskToMain::CannotConnectToTipOf(peer_id));
                assert_eq!((expected, None), run(&mut setup, vec![refusal]).await);
            }
        }

        #[apply(shared_tokio_runtime)]
        async fn only_the_target_peer_is_asked_for_blocks_and_not_too_often() {
            let (mut setup, blocks) = light_node_far_behind().await;
            let request = |max_response_len| BlockRequestBatch {
                known_blocks: vec![blocks[0].hash()],
                max_response_len,
                anchor: anchor_at(&blocks[1]),
            };
            let target = setup.peer_loop_handler.peer_id;
            let start = std::time::Instant::now();
            for (target_peer, requested_len, expected_len) in [
                (PeerId::random(), 1, None),
                (target, 1, Some(1)),
                (target, 1000, Some(STANDARD_BLOCK_BATCH_SIZE)),
            ] {
                let expected = expected_len
                    .map(|len| Action::Write(PeerMessage::BlockRequestBatch(request(len))));
                let mut mock = Mock::new(Vec::from_iter(expected));
                setup
                    .peer_loop_handler
                    .handle_main_task_message(
                        MainToPeerTask::RequestBlockBatch {
                            target_peer,
                            request: request(requested_len),
                        },
                        &mut mock,
                        &mut setup.peer_state,
                    )
                    .await
                    .unwrap();
                let was_asked = setup.peer_state.block_batch_requested_at.is_some();
                assert_eq!(expected_len.is_some(), was_asked);
            }
            assert!(start.elapsed() >= BLOCK_BATCH_REQUEST_INTERVAL);
        }

        #[apply(shared_tokio_runtime)]
        async fn fork_from_every_recent_tip_is_passed_to_main_loop() {
            let genesis = Block::genesis(NETWORK);
            let own_chain = valid_blocks(&genesis, 2, 5556001).await;

            // Fork points: genesis, block 1 and the tip.
            for fork_point in 0..=2 {
                let mut setup = light_node_at(NETWORK, &own_chain).await;
                let predecessor = [&genesis, &own_chain[0], &own_chain[1]][fork_point];
                let fork = valid_blocks(predecessor, 3 - fork_point, 5556002).await;

                let (last, ancestors) = fork.split_last().unwrap();
                let mut actions = vec![received(last)];
                for ancestor in ancestors.iter().rev() {
                    actions.extend([request_for(ancestor), received(ancestor)]);
                }
                let (sent, punishment) = run(&mut setup, actions).await;
                assert_eq!(Some(PeerTaskToMain::NewBlocks(fork)), sent);
                assert_eq!(None, punishment);
                assert!(setup.peer_state.fork_reconciliation_blocks.is_empty());
            }
        }

        #[apply(shared_tokio_runtime)]
        async fn invalid_block_is_sanctioned_and_nothing_is_passed_to_main_loop() {
            let genesis = Block::genesis(NETWORK);
            let blocks = valid_blocks(&genesis, 3, 5556003).await;

            // The block is validated at once if its parent is the tip, and
            // otherwise when its parent is received. No grandparent is requested.
            for num_known in [2, 1, 0] {
                let mut invalid = blocks[2].clone();
                invalid.kernel_mut().header.timestamp += Timestamp::millis(1);
                let mut setup = light_node_at(NETWORK, &blocks[..num_known]).await;
                let mut actions = vec![received(&invalid)];
                if num_known < 2 {
                    actions.extend([request_for(&blocks[1]), received(&blocks[1])]);
                }
                let (sent, punishment) = run(&mut setup, actions).await;
                assert_eq!(None, sent);
                let height = invalid.header().height;
                assert_eq!(
                    Some(NegativePeerSanction::InvalidBlock((height, invalid.hash()))),
                    punishment
                );
                assert!(setup.peer_state.fork_reconciliation_blocks.is_empty());
            }
        }

        #[apply(shared_tokio_runtime)]
        async fn block_that_is_not_the_requested_parent_is_ignored() {
            let genesis = Block::genesis(NETWORK);
            let blocks = valid_blocks(&genesis, 3, 5556004).await;
            let others = valid_blocks(&genesis, 3, 5556005).await;
            let mut setup = light_node_at(NETWORK, &[]).await;

            // Offer other blocks in place of each requested parent.
            let actions = vec![
                received(&blocks[2]),
                request_for(&blocks[1]),
                received(&others[1]),
                received(&others[0]),
                received(&blocks[1]),
                request_for(&blocks[0]),
                received(&others[0]),
                received(&others[2]),
                received(&blocks[0]),
            ];
            let (sent, punishment) = run(&mut setup, actions).await;
            assert_eq!(Some(PeerTaskToMain::NewBlocks(blocks)), sent);
            assert_eq!(None, punishment);
        }

        #[apply(shared_tokio_runtime)]
        async fn recent_tip_is_not_processed_again() {
            let blocks = valid_blocks(&Block::genesis(NETWORK), 2, 5556006).await;
            let mut setup = light_node_at(NETWORK, &blocks).await;
            let actions = blocks.iter().map(received).collect();
            assert_eq!((None, None), run(&mut setup, actions).await);
        }

        #[apply(shared_tokio_runtime)]
        async fn fork_below_the_recent_tips_is_given_up_without_sanction() {
            // The oldest recent tip is block 1, so forks from genesis are too
            // deep.
            let genesis = Block::genesis(NETWORK);
            let own_chain = valid_blocks(&genesis, MAX_NUM_ANCESTORS + 1, 5556007).await;
            let mut setup = light_node_at(NETWORK, &own_chain).await;
            let fork = valid_blocks(&genesis, 2, 5556008).await;

            let actions = vec![
                received(&fork[1]),
                request_for(&fork[0]),
                received(&fork[0]),
            ];
            assert_eq!((None, None), run(&mut setup, actions).await);
            assert!(setup.peer_state.fork_reconciliation_blocks.is_empty());

            // Block 1 cannot connect, so no parent is requested.
            let only_block1 = vec![received(&fork[0])];
            assert_eq!((None, None), run(&mut setup, only_block1).await);
            assert!(setup.peer_state.fork_reconciliation_blocks.is_empty());
        }

        #[apply(shared_tokio_runtime)]
        async fn no_parent_is_requested_if_the_path_exceeds_the_sync_mode_threshold() {
            use neptune_consensus::block::test_helpers::invalid_empty_block;

            for num_missing in [99, 100, 101] {
                let mut block = invalid_empty_block(&Block::genesis(NETWORK), NETWORK);
                block.kernel_mut().header.height = BlockHeight::from(num_missing + 1);
                block.kernel_mut().header.prev_block_digest = Digest::default();
                block.set_proof(BlockProof::SingleProof(NeptuneProof::invalid()));

                let mut setup = light_node_at(NETWORK, &[]).await;
                assert_eq!(
                    100,
                    setup
                        .peer_loop_handler
                        .global_state_lock
                        .cli()
                        .sync_mode_threshold
                );
                let mut actions = vec![received(&block)];
                let is_requested = num_missing < 100;
                if is_requested {
                    actions.push(Action::Write(PeerMessage::BlockRequestByHash(
                        Digest::default(),
                    )));
                }
                assert_eq!((None, None), run(&mut setup, actions).await);
                let kept = &setup.peer_state.fork_reconciliation_blocks;
                assert_eq!(is_requested, !kept.is_empty());
            }
        }

        #[apply(shared_tokio_runtime)]
        async fn block_below_the_activation_height_is_ignored_without_sanction() {
            use neptune_consensus::block::test_helpers::invalid_empty_block;

            let network = Network::Main;
            let mut block1 = invalid_empty_block(&Block::genesis(network), network);
            block1.set_proof(BlockProof::SingleProof(NeptuneProof::invalid()));
            let activation_height = ConsensusRuleSet::epsilon_activation_block_height(network);
            assert!(block1.header().height < activation_height);

            let mut setup = light_node_at(network, &[]).await;
            let actions = vec![received(&block1)];
            assert_eq!((None, None), run(&mut setup, actions).await);
            assert!(setup.peer_state.fork_reconciliation_blocks.is_empty());
        }

        #[apply(shared_tokio_runtime)]
        async fn request_for_genesis_tip_is_not_answered() {
            let mut setup = light_node_at(NETWORK, &[]).await;
            let hash = setup.genesis_block.hash();
            let actions = vec![Action::Read(PeerMessage::BlockRequestByHash(hash))];
            assert_eq!((None, None), run(&mut setup, actions).await);
        }

        #[apply(shared_tokio_runtime)]
        async fn tip_is_served_and_requests_for_other_blocks_are_not_sanctioned() {
            let blocks = valid_blocks(&Block::genesis(NETWORK), 2, 5556009).await;
            let mut setup = light_node_at(NETWORK, &blocks).await;
            let tip = PeerMessage::Block(Box::new(blocks[1].clone().try_into().unwrap()));

            let by_hash = |block: &Block| PeerMessage::BlockRequestByHash(block.hash());
            let by_height =
                |block: &Block| PeerMessage::BlockRequestByHeight(block.header().height);
            let actions = vec![
                Action::Read(by_hash(&blocks[0])),
                Action::Read(by_height(&blocks[0])),
                Action::Read(by_hash(&blocks[1])),
                Action::Write(tip.clone()),
                Action::Read(by_height(&blocks[1])),
                Action::Write(tip),
            ];
            assert_eq!((None, None), run(&mut setup, actions).await);
        }
    }

    mod proof_qualities {
        use itertools::Itertools;
        use neptune_consensus::transaction::Transaction;
        use neptune_mempool::transaction_proof_quality::TransactionProofQuality;
        use neptune_wallet::transaction_output::TxOutput;
        use strum::IntoEnumIterator;

        use super::*;
        use crate::application::config::cli_args;
        use crate::tests::shared::globalstate::mock_genesis_global_state;

        async fn tx_of_proof_quality(
            network: Network,
            quality: TransactionProofQuality,
        ) -> Transaction {
            let wallet_secret = WalletEntropy::devnet_wallet();
            let alice_key = wallet_secret.nth_generation_spending_key_for_tests(0);
            let alice_gsl = mock_genesis_global_state(
                1,
                wallet_secret,
                cli_args::Args::default_with_network(network),
            )
            .await;
            let alice = alice_gsl.lock_guard().await;
            let genesis_block = alice.chain.tip();
            let in_seven_months = genesis_block.header().timestamp + Timestamp::months(7);
            let prover_capability = match quality {
                TransactionProofQuality::ProofCollection => TxProvingCapability::ProofCollection,
                TransactionProofQuality::SingleProof => TxProvingCapability::SingleProof,
            };
            let config = TxCreationConfig::default()
                .recover_change_off_chain(alice_key.into())
                .with_prover_capability(prover_capability);
            let block_height = genesis_block.header().height;
            let consensus_rule_set = ConsensusRuleSet::infer_from(network, block_height);
            alice_gsl
                .api()
                .tx_initiator_internal()
                .create_transaction(
                    Vec::<TxOutput>::new().into(),
                    NativeCurrencyAmount::coins(1),
                    in_seven_months,
                    config,
                    consensus_rule_set,
                )
                .await
                .unwrap()
                .transaction()
                .clone()
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn client_favors_higher_proof_quality() {
            // In this scenario the peer is informed of a transaction that it
            // already knows, and it's tested that it checks the proof quality
            // field and verifies that it exceeds the proof in the mempool
            // before requesting the transasction.
            let network = Network::Testnet(42);
            let proof_collection_tx =
                tx_of_proof_quality(network, TransactionProofQuality::ProofCollection).await;
            let single_proof_tx =
                tx_of_proof_quality(network, TransactionProofQuality::SingleProof).await;

            for (own_tx_pq, new_tx_pq) in
                TransactionProofQuality::iter().cartesian_product(TransactionProofQuality::iter())
            {
                use TransactionProofQuality::*;

                let (
                    _peer_broadcast_tx,
                    from_main_rx_clone,
                    to_main_tx,
                    mut to_main_rx1,
                    _,
                    _,
                    mut alice,
                    handshake,
                ) = get_test_genesis_setup(1, cli_args::Args::default_with_network(network))
                    .await
                    .unwrap();

                let (own_tx, new_tx) = match (own_tx_pq, new_tx_pq) {
                    (ProofCollection, ProofCollection) => {
                        (&proof_collection_tx, &proof_collection_tx)
                    }
                    (ProofCollection, SingleProof) => (&proof_collection_tx, &single_proof_tx),
                    (SingleProof, ProofCollection) => (&single_proof_tx, &proof_collection_tx),
                    (SingleProof, SingleProof) => (&single_proof_tx, &single_proof_tx),
                };

                alice
                    .lock_guard_mut()
                    .await
                    .mempool_insert((*own_tx).to_owned(), UpgradePriority::Irrelevant)
                    .await;

                let tx_notification: TransactionNotification = new_tx.try_into().unwrap();

                let own_proof_is_supreme = own_tx_pq >= new_tx_pq;
                let mock = if own_proof_is_supreme {
                    Mock::new(vec![
                        Action::Read(PeerMessage::TransactionNotification(tx_notification)),
                        Action::Read(PeerMessage::Bye),
                    ])
                } else {
                    Mock::new(vec![
                        Action::Read(PeerMessage::TransactionNotification(tx_notification)),
                        Action::Write(PeerMessage::TransactionRequest(tx_notification.txid)),
                        Action::Read(PeerMessage::Transaction(Box::new(
                            new_tx.try_into().unwrap(),
                        ))),
                        Action::Read(PeerMessage::Bye),
                    ])
                };

                let now = proof_collection_tx.kernel.timestamp;
                let peer_address = get_dummy_socket_address(0);
                let mut peer_loop_handler = PeerLoopHandler::with_mocked_time(
                    to_main_tx,
                    alice.clone(),
                    pseudorandom_peer_id(&peer_address),
                    socketaddr_to_multiaddr(peer_address),
                    handshake,
                    false,
                    now,
                );
                let mut peer_state = MutablePeerState::new(handshake.tip_header.height);

                peer_loop_handler
                    .run(mock, from_main_rx_clone, &mut peer_state)
                    .await
                    .unwrap();

                if own_proof_is_supreme {
                    match to_main_rx1.try_recv() {
                        Err(TryRecvError::Empty) => (),
                        Err(TryRecvError::Disconnected) => {
                            panic!("to_main channel must still be open")
                        }
                        Ok(_) => panic!("to_main channel must be empty"),
                    }
                } else {
                    match to_main_rx1.try_recv() {
                        Err(TryRecvError::Empty) => panic!("Transaction must be sent to main loop"),
                        Err(TryRecvError::Disconnected) => {
                            panic!("to_main channel must still be open")
                        }
                        Ok(PeerTaskToMain::Transaction(_)) => (),
                        _ => panic!("Unexpected result from channel"),
                    }
                }
            }
        }
    }

    mod sync_challenges {
        use itertools::Itertools;
        use neptune_p2p::peer::peer_info::pseudorandom_peer_id;

        use super::*;
        use crate::tests::shared::blocks::fake_valid_sequence_of_blocks_for_tests_dyn;

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn bad_sync_challenge_height_greater_than_tip() {
            // Criterium: Challenge height may not exceed that of tip in the
            // request.

            let network = Network::Testnet(42);
            let (
                _alice_main_to_peer_tx,
                alice_main_to_peer_rx,
                alice_peer_to_main_tx,
                alice_peer_to_main_rx,
                _,
                _,
                mut alice,
                alice_hsd,
            ) = get_test_genesis_setup(0, cli_args::Args::default_with_network(network))
                .await
                .unwrap();
            let genesis_block: Block = Block::genesis(network);
            let blocks: [Block; 11] = fake_valid_sequence_of_blocks_for_tests(
                &genesis_block,
                Timestamp::hours(1),
                Default::default(),
                network,
            )
            .await;
            for block in &blocks {
                alice.set_new_tip(block.clone()).await.unwrap();
            }

            let bh12 = blocks.last().unwrap().header().height;
            let sync_challenge = SyncChallenge {
                tip_digest: blocks[9].hash(),
                challenges: [bh12; 10],
            };
            let alice_p2p_messages = Mock::new(vec![
                Action::Read(PeerMessage::SyncChallenge(sync_challenge)),
                Action::Read(PeerMessage::Bye),
            ]);

            let peer_address = get_dummy_socket_address(0);
            let mut alice_peer_loop_handler = PeerLoopHandler::new(
                alice_peer_to_main_tx.clone(),
                alice.clone(),
                pseudorandom_peer_id(&peer_address),
                socketaddr_to_multiaddr(peer_address),
                alice_hsd,
                false,
            );
            alice_peer_loop_handler
                .run_wrapper(alice_p2p_messages, alice_main_to_peer_rx)
                .await
                .unwrap();

            drop(alice_peer_to_main_rx);

            let latest_sanction = alice
                .peers()
                .stored_standing(peer_address.ip())
                .await
                .unwrap();
            assert_eq!(
                NegativePeerSanction::InvalidSyncChallenge,
                latest_sanction
                    .latest_punishment
                    .expect("peer must be sanctioned")
                    .0
            );
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn bad_sync_challenge_genesis_block_doesnt_crash_client() {
            // Criterium: Challenge may not point to genesis block, or block 1, as
            // tip.

            let network = Network::Main;
            let genesis_block: Block = Block::genesis(network);

            let (
                _alice_main_to_peer_tx,
                alice_main_to_peer_rx,
                alice_peer_to_main_tx,
                alice_peer_to_main_rx,
                _,
                _,
                alice,
                alice_hsd,
            ) = get_test_genesis_setup(0, cli_args::Args::default_with_network(network))
                .await
                .unwrap();

            let sync_challenge = SyncChallenge {
                tip_digest: genesis_block.hash(),
                challenges: [BlockHeight::genesis(); 10],
            };

            let alice_p2p_messages = Mock::new(vec![
                Action::Read(PeerMessage::SyncChallenge(sync_challenge)),
                Action::Read(PeerMessage::Bye),
            ]);

            let peer_address = get_dummy_socket_address(0);
            let mut alice_peer_loop_handler = PeerLoopHandler::new(
                alice_peer_to_main_tx.clone(),
                alice.clone(),
                pseudorandom_peer_id(&peer_address),
                socketaddr_to_multiaddr(peer_address),
                alice_hsd,
                false,
            );
            alice_peer_loop_handler
                .run_wrapper(alice_p2p_messages, alice_main_to_peer_rx)
                .await
                .unwrap();

            drop(alice_peer_to_main_rx);

            let latest_sanction = alice
                .peers()
                .stored_standing(peer_address.ip())
                .await
                .unwrap();
            assert_eq!(
                NegativePeerSanction::InvalidSyncChallenge,
                latest_sanction
                    .latest_punishment
                    .expect("peer must be sanctioned")
                    .0
            );
        }

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn sync_challenge_happy_path() -> Result<()> {
            // Bob notifies Alice of a block whose parameters satisfy the sync mode
            // criterion. Alice issues a challenge. Bob responds. Alice enters into
            // sync mode.

            let mut rng = rand::rng();
            let network = Network::Testnet(42);
            let genesis_block: Block = Block::genesis(network);

            const ALICE_SYNC_MODE_THRESHOLD: usize = 10;
            let alice_cli = cli_args::Args {
                sync_mode_threshold: ALICE_SYNC_MODE_THRESHOLD,
                network,
                ..Default::default()
            };
            let (
                _alice_main_to_peer_tx,
                alice_main_to_peer_rx,
                alice_peer_to_main_tx,
                mut alice_peer_to_main_rx,
                _,
                _,
                mut alice,
                alice_hsd,
            ) = get_test_genesis_setup(0, alice_cli).await?;
            let _alice_socket_address = get_dummy_socket_address(0);

            let (
                _bob_main_to_peer_tx,
                _bob_main_to_peer_rx,
                _bob_peer_to_main_tx,
                _bob_peer_to_main_rx,
                _,
                _,
                mut bob,
                _bob_hsd,
            ) = get_test_genesis_setup(0, cli_args::Args::default_with_network(network)).await?;
            let bob_socket_address = get_dummy_socket_address(0);

            let now = genesis_block.header().timestamp + Timestamp::hours(1);
            let block_1 = fake_valid_block_for_tests(&alice, rng.random()).await;
            assert!(
                block_1.is_valid(&genesis_block, now, network).await,
                "Block must be valid for this test to make sense"
            );
            let alice_tip = &block_1;
            alice.set_new_tip(block_1.clone()).await?;
            bob.set_new_tip(block_1.clone()).await?;

            // produce enough blocks to ensure alice needs to go into sync mode
            // with this block notification.
            let blocks = fake_valid_sequence_of_blocks_for_tests_dyn(
                &block_1,
                network.target_block_interval(),
                (0..rng.random_range(ALICE_SYNC_MODE_THRESHOLD + 1..20))
                    .map(|_| rng.random())
                    .collect_vec(),
                network,
            )
            .await;
            for block in &blocks {
                bob.set_new_tip(block.clone()).await?;
            }
            let bob_tip = blocks.last().unwrap();
            // Peers of this version announce blocks without proof of work.
            let alice_hsd = HandshakeData {
                version: VersionString::new_from_str("0.19.0"),
                ..alice_hsd
            };

            let block_notification_from_bob = PeerBlockNotification {
                hash: bob_tip.hash(),
                height: bob_tip.header().height,
                cumulative_proof_of_work: bob_tip.header().cumulative_proof_of_work,
            };

            let alice_rng_seed = rng.random::<[u8; 32]>();
            let mut alice_rng_clone = StdRng::from_seed(alice_rng_seed);
            let sync_challenge_from_alice = SyncChallenge::generate(
                &block_notification_from_bob,
                alice_tip.header().height,
                alice_rng_clone.random(),
            );

            println!(
                "sync challenge from alice:\n{:?}",
                sync_challenge_from_alice
            );

            let sync_challenge_response_from_bob = bob
                .lock_guard()
                .await
                .response_to_sync_challenge(sync_challenge_from_alice)
                .await
                .expect("should be able to respond to sync challenge");

            let alice_p2p_messages = Mock::new(vec![
                Action::Read(PeerMessage::BlockNotification(block_notification_from_bob)),
                Action::Write(PeerMessage::SyncChallenge(sync_challenge_from_alice)),
                Action::Read(PeerMessage::SyncChallengeResponse(Box::new(
                    sync_challenge_response_from_bob,
                ))),
                Action::Read(PeerMessage::BlockNotification(block_notification_from_bob)),
                // Ensure no 2nd sync challenge is sent, as timeout has not yet passed.
                // The absence of a Write here checks that a 2nd challenge isn't sent
                // when a successful was just received.
                Action::Read(PeerMessage::Bye),
            ]);

            let bob_multiaddr = socketaddr_to_multiaddr(bob_socket_address);
            let mut alice_peer_loop_handler = PeerLoopHandler::with_mocked_time(
                alice_peer_to_main_tx.clone(),
                alice.clone(),
                pseudorandom_peer_id(&bob_socket_address),
                bob_multiaddr.clone(),
                alice_hsd,
                false,
                bob_tip.header().timestamp,
            );
            alice_peer_loop_handler.set_rng(StdRng::from_seed(alice_rng_seed));
            alice_peer_loop_handler
                .run_wrapper(alice_p2p_messages, alice_main_to_peer_rx)
                .await?;

            // AddPeerMaxBlockHeight message triggered *after* sync challenge
            let mut expected_anchor_mmra = bob_tip.body().block_mmr_accumulator.clone();
            expected_anchor_mmra.append(bob_tip.hash());
            let expected_message_from_alice_peer_loop = PeerTaskToMain::AddPeerMaxBlockHeight {
                peer_id: pseudorandom_peer_id(&bob_socket_address),
                peer_address: bob_multiaddr,
                claimed_height: bob_tip.header().height,
                claimed_cumulative_pow: bob_tip.header().cumulative_proof_of_work,
                claimed_block_mmra: expected_anchor_mmra,
                claimed_tip_header: Box::new(*bob_tip.header()),
                claimed_block_digest: bob_tip.hash(),
            };
            let observed_message_from_alice_peer_loop = alice_peer_to_main_rx.recv().await.unwrap();
            assert_eq!(
                expected_message_from_alice_peer_loop,
                observed_message_from_alice_peer_loop
            );

            Ok(())
        }
    }
}
