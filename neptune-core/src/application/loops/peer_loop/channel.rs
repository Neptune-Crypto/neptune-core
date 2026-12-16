use libp2p::Multiaddr;
use libp2p::PeerId;
use neptune_consensus::block::block_header::BlockHeader;
use neptune_consensus::block::Block;
use neptune_consensus::chaintx::link_tx::LinkTx;
use neptune_consensus::transaction::Transaction;
use neptune_mutator_set::mutator_set_accumulator::MutatorSetAccumulator;
use neptune_p2p::block_proposal_notification::BlockProposalNotification;
use neptune_p2p::peer::link_tx_notification::LinkTxNotification;
use neptune_p2p::peer::transaction_notification::TransactionNotification;
use neptune_p2p::peer::BlockRequestBatch;
use neptune_primitives::block_height::BlockHeight;
use neptune_primitives::difficulty_control::ProofOfWork;
use tasm_lib::triton_vm::prelude::Digest;
use tasm_lib::twenty_first::prelude::MmrMembershipProof;
use tasm_lib::twenty_first::util_types::mmr::mmr_accumulator::MmrAccumulator;

use crate::application::loops::sync_loop::synchronization_bit_mask::SynchronizationBitMask;
use crate::state::tip_search::TipCandidate;

#[derive(Clone, Debug, strum::Display)]
pub(crate) enum MainToPeerTask {
    Block(Box<Block>),
    BlockProposalNotification(BlockProposalNotification),
    RequestBlockByHeight {
        target_peer: PeerId,
        height: BlockHeight,
    },

    /// Ask one peer for its archival mutator set as of a block.
    RequestArchivalMutatorSet {
        target_peer: PeerId,
        block_hash: Digest,

        msa_after: MutatorSetAccumulator,
    },
    RequestBlockNotification,

    /// Ask all peers for their tips, to choose one to start from.
    RequestTip,

    /// Ask one peer for the blocks after the first known block that is
    /// canonical to the peer.
    RequestBlockBatch {
        target_peer: PeerId,
        request: BlockRequestBatch,
    },

    /// sanction a peer for failing to respond to sync request
    PeerSynchronizationTimeout(PeerId),

    /// Publish knowledge of a transaction
    TransactionNotification(TransactionNotification),

    /// Publish knowledge of a link transaction
    LinkTxNotification(LinkTxNotification),

    /// Disconnect from a specific peer
    Disconnect(PeerId),

    /// Disconnect from all peers
    DisconnectAll(),

    /// Informs the peer which blocks we have while syncing.
    SyncCoverage {
        coverage: SynchronizationBitMask,
        peer_handle: PeerId,
    },

    /// Informs a peer that its validated block request cannot be served,
    /// because no authentication path relative to its anchor could be
    /// produced.
    UnableToServeValidatedBlock {
        peer_handle: PeerId,
    },

    /// Sends a syncing peer a block we have downloaded already but not
    /// processed.
    SyncBlock {
        block: Box<Block>,
        peer_handle: PeerId,
        /// An authentication path proving the block's membership in the chain
        /// anchored by the peer's sync anchor, if one could be produced.
        auth_path: Option<MmrMembershipProof>,
    },
}

impl MainToPeerTask {
    pub fn get_type(&self) -> String {
        match self {
            MainToPeerTask::Block(_) => "block",
            MainToPeerTask::RequestBlockByHeight { .. } => "req block by height",
            MainToPeerTask::RequestArchivalMutatorSet { .. } => "req archival mutator set",
            MainToPeerTask::PeerSynchronizationTimeout(_) => "peer sync timeout",
            MainToPeerTask::TransactionNotification(_) => "transaction notification",
            MainToPeerTask::LinkTxNotification(_) => "link tx notification",
            MainToPeerTask::Disconnect(_) => "disconnect",
            MainToPeerTask::DisconnectAll() => "disconnect all",
            MainToPeerTask::BlockProposalNotification(_) => "block proposal notification",
            MainToPeerTask::RequestBlockNotification => "request for block notification",
            MainToPeerTask::RequestTip => "request for tip",
            MainToPeerTask::RequestBlockBatch { .. } => "request for block batch",
            MainToPeerTask::SyncCoverage { .. } => "sync coverage",
            MainToPeerTask::SyncBlock { .. } => "sync block",
            MainToPeerTask::UnableToServeValidatedBlock { .. } => "unable to serve validated block",
        }
        .to_string()
    }

    /// Function to filter out messages that should be ignored when all state
    /// updates have been paused.
    pub(crate) fn ignore_on_freeze(&self) -> bool {
        match self {
            MainToPeerTask::Block(_) => true,
            MainToPeerTask::BlockProposalNotification(_) => true,
            MainToPeerTask::RequestBlockByHeight { .. } => true,
            MainToPeerTask::RequestArchivalMutatorSet { .. } => true,
            MainToPeerTask::PeerSynchronizationTimeout(_) => true,
            MainToPeerTask::TransactionNotification(_) => true,
            MainToPeerTask::LinkTxNotification(_) => true,
            MainToPeerTask::Disconnect(_) => false,
            MainToPeerTask::DisconnectAll() => false,
            MainToPeerTask::RequestBlockNotification => false,
            MainToPeerTask::RequestTip => true,
            MainToPeerTask::RequestBlockBatch { .. } => true,
            MainToPeerTask::SyncCoverage { .. } => true,
            MainToPeerTask::SyncBlock { .. } => true,
            MainToPeerTask::UnableToServeValidatedBlock { .. } => true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, strum::Display)]
pub(crate) enum PeerTaskToMain {
    NewBlocks(Vec<Block>),
    AddPeerMaxBlockHeight {
        peer_id: PeerId,
        peer_address: Multiaddr,
        claimed_height: BlockHeight,
        claimed_cumulative_pow: ProofOfWork,

        /// The MMR *after* adding the tip hash, so not the one contained in the
        /// tip, but in its child.
        claimed_block_mmra: MmrAccumulator,
        claimed_tip_header: Box<BlockHeader>,
        claimed_block_digest: Digest,
    },

    Transaction(Box<PeerTaskToMainTransaction>),
    LinkTx(Box<PeerTaskToMainLinkTx>),
    BlockProposal(Box<Block>),
    NewSyncTarget(Box<Block>),
    /// A downloaded middle block for the sync loop, along with its
    /// authentication path relative to the sync anchor, if it arrived with
    /// one. The peer task *must* have validated the authentication path if one
    /// is set.
    NewSyncBlock(Box<Block>, PeerId, Option<MmrMembershipProof>),
    NewPeer(PeerId),
    DroppedPeer(PeerId),
    SyncCoverage(SynchronizationBitMask, PeerId),
    /// A peer requests a block that is managed by the sync loop. If the
    /// request carried an anchor, the served block should be authenticated
    /// against it.
    PeerWantsSyncBlock(PeerId, BlockHeight, Option<MmrAccumulator>),

    // Node wants to ban the peer. The legacy peer-to-peer stack already takes
    // care of this in the destructor of the peer loop. However, for the ban to
    // have effect at the libp2p network stack as well, this message must reach
    // there. So: send a message to the main loop to be relayed to the
    // NetworkActor.
    Ban(PeerId),

    /// A peer offers a block to start from. The peer task *must* have
    /// validated the block.
    TipCandidate(PeerId, Box<TipCandidate>),

    /// The archival mutator set as of a block was downloaded and can be
    /// installed. The peer task *must* have validated the mutator set.
    ArchivalMutatorSet(Digest),

    /// The peer refused to send the archival mutator set as of its tip,
    /// because its tip has changed.
    ArchivalMutatorSetRefused(PeerId),

    /// The peer's tip has more work than the own tip, but no path to it from a
    /// recent tip can be adopted. The peer task *must* have validated the
    /// peer's tip.
    CannotConnectToTipOf(PeerId),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerTaskToMainTransaction {
    pub transaction: Transaction,
    pub confirmable_for_block: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerTaskToMainLinkTx {
    pub link_tx: LinkTx,
    pub confirmable_for_block: Digest,
}

impl PeerTaskToMain {
    pub fn get_type(&self) -> String {
        match self {
            PeerTaskToMain::NewBlocks(_) => "new blocks",
            PeerTaskToMain::AddPeerMaxBlockHeight { .. } => "add peer max block height",
            PeerTaskToMain::Transaction(_) => "transaction",
            PeerTaskToMain::LinkTx(_) => "link tx",
            PeerTaskToMain::BlockProposal(_) => "block proposal",
            PeerTaskToMain::NewSyncTarget(_block) => "new sync target",
            PeerTaskToMain::NewSyncBlock(..) => "new sync block",
            PeerTaskToMain::NewPeer { .. } => "new peer",
            PeerTaskToMain::DroppedPeer(_) => "dropped peer",
            PeerTaskToMain::SyncCoverage(_, _) => "sync coverage",
            PeerTaskToMain::PeerWantsSyncBlock(..) => "peer wants sync block",
            PeerTaskToMain::Ban(_) => "node wants to ban a malicious peer",
            PeerTaskToMain::TipCandidate(..) => "tip candidate",
            PeerTaskToMain::ArchivalMutatorSet(_) => "archival mutator set",
            PeerTaskToMain::ArchivalMutatorSetRefused(_) => "archival mutator set refused",
            PeerTaskToMain::CannotConnectToTipOf(_) => "cannot connect to tip",
        }
        .to_string()
    }
}
