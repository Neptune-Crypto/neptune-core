pub mod archival_mutator_set_request;
pub mod handshake_data;
pub mod link_tx_notification;
pub mod peer_block_notifications;
pub mod peer_info;
pub mod transaction_notification;
pub mod transfer_block;
pub mod transfer_block_kernel;
pub mod transfer_link_tx;
pub mod transfer_sync_bit_mask;
pub mod transfer_transaction;

use std::collections::HashSet;
use std::fmt::Display;
use std::net::SocketAddr;
use std::time::Duration;
use std::time::SystemTime;

use archival_mutator_set_request::ArchivalMutatorSetDownload;
use archival_mutator_set_request::ArchivalMutatorSetFrame;
use archival_mutator_set_request::ArchivalMutatorSetRequest;
use handshake_data::HandshakeData;
use link_tx_notification::LinkTxNotification;
use neptune_consensus::block::Block;
use neptune_consensus::block::block_header::BlockHeaderWithBlockHashWitness;
use neptune_mempool::transaction_kernel_id::TransactionKernelId;
use neptune_mutator_set::mutator_set_accumulator::MutatorSetAccumulator;
use neptune_primitives::block_height::BlockHeight;
use neptune_primitives::timestamp::Timestamp;
use peer_block_notifications::PeerBlockNotification;
#[cfg(any(feature = "mock-rpc", test))]
use rand::Rng;
#[cfg(any(feature = "mock-rpc", test))]
use rand::RngExt;
use serde::Deserialize;
use serde::Serialize;
use tasm_lib::twenty_first::prelude::MmrMembershipProof;
use tasm_lib::twenty_first::tip5::digest::Digest;
use tasm_lib::twenty_first::util_types::mmr::mmr_accumulator::MmrAccumulator;
use tracing::trace;
use transaction_notification::TransactionNotification;
use transfer_link_tx::TransferLinkTx;
use transfer_transaction::TransferTransaction;

use crate::block_proposal_notification::BlockProposalNotification;
use crate::peer::transfer_block::TransferBlock;
use crate::peer::transfer_block_kernel::TransferBlockKernel;
use crate::peer::transfer_sync_bit_mask::TransferSyncBitMask;

pub type InstanceId = u128;

pub const SYNC_CHALLENGE_POW_WITNESS_LENGTH: usize = 10;
pub const SYNC_CHALLENGE_NUM_BLOCK_PAIRS: usize = 10;

pub trait Sanction {
    fn severity(self) -> i32;
}

/// The reason for degrading a peer's standing
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Hash, strum::Display)]
#[cfg_attr(any(test, feature = "mock-rpc"), derive(strum::EnumCount))]
pub enum NegativePeerSanction {
    InvalidBlock((BlockHeight, Digest)),
    DifferentGenesis,
    ForkResolutionError((BlockHeight, u16, Digest)),
    SynchronizationTimeout,

    InvalidSyncChallenge,
    InvalidSyncChallengeResponse,
    TimedOutSyncChallengeResponse,
    UnexpectedSyncChallengeResponse,
    FishyPowEvolutionChallengeResponse,
    FishyDifficultiesChallengeResponse,

    FloodPeerListResponse,
    BlockRequestUnknownHeight,

    // Be careful about using this too much as it's bad for log opportunities.
    InvalidMessage,
    NonMinedTransactionHasCoinbase,
    TooShortBlockBatch,

    /// A anchor-authenticated block was received outside of syncing
    ReceivedBatchBlocksOutsideOfSync,

    BatchBlocksInvalidStartHeight,
    BatchBlocksUnknownRequest,
    BatchBlocksRequestEmpty,
    BatchBlocksRequestTooManyDigests,

    InvalidTransaction,
    UnconfirmableTransaction,
    TransactionWithNegativeFee,
    DoubleSpendingTransaction,
    CannotApplyTransactionToMutatorSet,
    OversizedAnnouncement,
    /// A message exceeds the size limit for its kind, or a block does during
    /// fork reconciliation (RAM exhaustion attack).
    OversizedBlock,

    InvalidBlockMmrAuthentication,

    InvalidTransferBlock,

    BlockProposalNotFound,
    InvalidBlockProposal,
    NonFavorableBlockProposal,
    BlockProposalFromBlockedPeer,
    RequestForUnknownBlock,
    RequestForGenesisBlock,

    UnwantedMessage,

    NoStandingFoundMaybeCrash,

    /// A sync challenge was received. Is punished to prevent many challenges
    /// from same peer, as they're expensive (in disk I/O and networking
    /// bandwidth) to respond to.
    ReceivedSyncChallenge,
    UnrelayableTransaction,

    /// A transaction was missing lustration announcements
    MissingLustrationAnnouncement,

    /// A transaction was received that would make the lustration counter
    /// negative.
    LustrationsWouldMakeCounterNegative,

    /// Peer shared invalid synchronization bit mask.
    InvalidSyncCoverage,

    /// Peer announced an object, was asked for it, and did not deliver it in
    /// time.
    StalledRequest,

    /// More block requests than the node serves one peer per minute.
    ExcessiveBlockRequests,

    /// A frame of the archival mutator set was requested. Carries the number
    /// of frames the whole set takes, so that one download costs the same
    /// whatever its size, and a second one within the standing window bans the
    /// peer.
    ArchivalMutatorSetRequest(u64),

    /// The archival mutator set the peer sent does not validate.
    InvalidArchivalMutatorSet,
}

/// The reason for improving a peer's standing
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Hash, strum::Display)]
#[cfg_attr(any(test, feature = "mock-rpc"), derive(strum::EnumCount))]
pub enum PositivePeerSanction {
    // positive sanctions (standing-improving)
    // We only reward events that are unlikely to occur more frequently than the
    // target block frequency. This should make it impossible for an attacker
    // to quickly ramp up their standing with peers, provided that they are on
    // the global tip.
    ValidBlocks(usize),
    NewBlockProposal,
}

impl Sanction for NegativePeerSanction {
    fn severity(self) -> i32 {
        match self {
            NegativePeerSanction::InvalidBlock(_) => -10,
            NegativePeerSanction::DifferentGenesis => i32::MIN,
            NegativePeerSanction::ForkResolutionError((_height, count, _digest)) => {
                i32::from(count).saturating_mul(-1)
            }
            NegativePeerSanction::SynchronizationTimeout => -2,
            NegativePeerSanction::FloodPeerListResponse => -2,
            NegativePeerSanction::InvalidMessage => -1,
            NegativePeerSanction::TooShortBlockBatch => -2,
            NegativePeerSanction::ReceivedBatchBlocksOutsideOfSync => -2,
            NegativePeerSanction::BatchBlocksInvalidStartHeight => -2,
            NegativePeerSanction::BatchBlocksUnknownRequest => -10,
            NegativePeerSanction::BlockRequestUnknownHeight => -1,
            NegativePeerSanction::InvalidTransaction => -10,
            NegativePeerSanction::UnconfirmableTransaction => -2,
            NegativePeerSanction::TransactionWithNegativeFee => -22,
            NegativePeerSanction::DoubleSpendingTransaction => -7,
            NegativePeerSanction::CannotApplyTransactionToMutatorSet => -3,
            NegativePeerSanction::OversizedAnnouncement => -10,
            NegativePeerSanction::OversizedBlock => -200,
            NegativePeerSanction::NonMinedTransactionHasCoinbase => -10,
            NegativePeerSanction::NoStandingFoundMaybeCrash => -20,
            NegativePeerSanction::BlockProposalNotFound => -1,
            NegativePeerSanction::InvalidBlockProposal => -50,
            NegativePeerSanction::RequestForUnknownBlock => -5,
            NegativePeerSanction::RequestForGenesisBlock => -100,
            NegativePeerSanction::UnwantedMessage => -1,
            NegativePeerSanction::NonFavorableBlockProposal => -2,
            NegativePeerSanction::BlockProposalFromBlockedPeer => -10,
            NegativePeerSanction::BatchBlocksRequestEmpty => -10,
            NegativePeerSanction::InvalidSyncChallenge => -50,
            NegativePeerSanction::InvalidSyncChallengeResponse => -300,
            NegativePeerSanction::UnexpectedSyncChallengeResponse => -1,
            NegativePeerSanction::InvalidTransferBlock => -50,
            NegativePeerSanction::TimedOutSyncChallengeResponse => -10,
            NegativePeerSanction::InvalidBlockMmrAuthentication => -4,
            NegativePeerSanction::BatchBlocksRequestTooManyDigests => -50,
            NegativePeerSanction::FishyPowEvolutionChallengeResponse => -21,
            NegativePeerSanction::FishyDifficultiesChallengeResponse => -21,
            NegativePeerSanction::ReceivedSyncChallenge => -30,
            NegativePeerSanction::UnrelayableTransaction => -10,
            NegativePeerSanction::MissingLustrationAnnouncement => -1,
            NegativePeerSanction::LustrationsWouldMakeCounterNegative => -1,
            NegativePeerSanction::InvalidSyncCoverage => -100,
            NegativePeerSanction::StalledRequest => -1,
            NegativePeerSanction::ExcessiveBlockRequests => -1,
            NegativePeerSanction::InvalidArchivalMutatorSet => -1000,
            NegativePeerSanction::ArchivalMutatorSetRequest(frames) => {
                let frames = u32::try_from(std::cmp::max(frames, 1)).unwrap_or(u32::MAX);
                -i32::try_from(500_u32.div_ceil(frames)).unwrap_or(i32::MAX)
            }
        }
    }
}

/// The reason for changing a peer's standing.
///
/// Sanctions can be positive (rewards) or negative (punishments).
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum PeerSanction {
    Positive(PositivePeerSanction),
    Negative(NegativePeerSanction),
}

impl Sanction for PositivePeerSanction {
    fn severity(self) -> i32 {
        match self {
            PositivePeerSanction::ValidBlocks(number) => number
                .try_into()
                .map(|n: i32| n.saturating_mul(10))
                .unwrap_or(i32::MAX),
            PositivePeerSanction::NewBlockProposal => 7,
        }
    }
}

impl Sanction for PeerSanction {
    fn severity(self) -> i32 {
        match self {
            PeerSanction::Positive(positive_peer_sanction) => positive_peer_sanction.severity(),
            PeerSanction::Negative(negative_peer_sanction) => negative_peer_sanction.severity(),
        }
    }
}

/// How long negative peer standing takes to halve.
pub const STANDING_HALF_LIFE: Duration = Duration::from_secs(48 * 60 * 60);

/// This is the object that gets stored in the database to record how well a
/// peer has behaved so far.
//
// The most central methods are [PeerStanding::sanction] and
// [PeerStanding::is_bad].
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct PeerStanding {
    /// The standing as last recorded. The higher, the better. Negative
    /// values decay with time; read [`Self::standing_now`] for the value that
    /// applies now.
    pub standing: i32,

    pub latest_punishment: Option<(NegativePeerSanction, SystemTime)>,

    pub latest_reward: Option<(PositivePeerSanction, SystemTime)>,

    pub peer_tolerance: i32,
}
#[derive(Debug, Clone, Copy, Default)]
pub struct StandingExceedsBanThreshold;

impl Display for StandingExceedsBanThreshold {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "standing exceeds ban threshold")
    }
}

impl std::error::Error for StandingExceedsBanThreshold {}

impl PeerStanding {
    pub fn new(peer_tolerance: u16) -> Self {
        assert!(peer_tolerance > 0, "peer tolerance must be positive");
        Self {
            peer_tolerance: i32::from(peer_tolerance),
            standing: 0,
            latest_punishment: None,
            latest_reward: None,
        }
    }

    /// Sanction peer. If (and only if) the peer is now in
    /// [bad standing](Self::is_bad), returns an error.
    pub fn sanction(&mut self, sanction: PeerSanction) -> Result<(), StandingExceedsBanThreshold> {
        // Reduce negative standing with time-decay, before applying this
        // sanction.
        self.realise_decay();

        self.standing = self
            .standing
            .saturating_add(sanction.severity())
            .clamp(-self.peer_tolerance, self.peer_tolerance);
        trace!(
            "new standing: {}, peer tolerance: {}",
            self.standing, self.peer_tolerance
        );
        let now = SystemTime::now();
        match sanction {
            PeerSanction::Negative(sanction) => self.latest_punishment = Some((sanction, now)),
            PeerSanction::Positive(sanction) => self.latest_reward = Some((sanction, now)),
        }

        self.is_good()
            .then_some(())
            .ok_or(StandingExceedsBanThreshold)
    }

    /// Clear peer standing record
    pub fn clear_standing(&mut self) {
        self.standing = 0;
        self.latest_punishment = None;
        self.latest_reward = None;
    }

    pub fn is_negative(&self) -> bool {
        self.standing_now().is_negative()
    }

    /// The number of whole half-lives that have passed since the peer was last
    /// punished.
    fn half_lives_since_punishment(&self) -> u32 {
        let Some((_sanction, punished_at)) = self.latest_punishment else {
            return 0;
        };

        // A clock that has moved backwards returns 0 half lives.
        let Ok(elapsed) = punished_at.elapsed() else {
            return 0;
        };

        u32::try_from(elapsed.as_secs() / STANDING_HALF_LIFE.as_secs()).unwrap_or(u32::MAX)
    }

    /// The standing as it applies now.
    ///
    /// Negative standing decays toward zero, halving every
    /// [`STANDING_HALF_LIFE`], so that a peer sanctioned once is not shut out
    /// for the lifetime of the database. Positive standing does not decay.
    pub fn standing_now(&self) -> i32 {
        if !self.standing.is_negative() {
            return self.standing;
        }

        // Arithmetic shift halves toward negative infinity, which errs on the
        // side of keeping the sanction.
        match self.half_lives_since_punishment() {
            0 => self.standing,
            half_lives if half_lives >= i32::BITS => 0,
            half_lives => self.standing >> half_lives,
        }
    }

    /// Reduce any negative standing with the right number of half lives.
    fn realise_decay(&mut self) {
        let half_lives = self.half_lives_since_punishment();
        if half_lives == 0 {
            return;
        }

        self.standing = self.standing_now();
        if let Some((sanction, punished_at)) = self.latest_punishment {
            let consumed = STANDING_HALF_LIFE.saturating_mul(half_lives);
            self.latest_punishment = punished_at
                .checked_add(consumed)
                .map(|advanced| (sanction, advanced));
        }
    }

    /// Whether the peer is currently prevented from connecting.
    pub fn is_bad(&self) -> bool {
        self.standing_now() <= -self.peer_tolerance
    }

    pub fn is_good(&self) -> bool {
        !self.is_bad()
    }
}

impl Display for PeerStanding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.standing_now())
    }
}

/// A message sent between peers to inform them whether the connection was
/// accepted or refused (and if so, for what reason).
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum TransferConnectionStatus {
    Refused(ConnectionRefusedReason),
    Accepted,
}

/// A success code for internal use, pertaining to the establishment
/// of a connection to a peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InternalConnectionStatus {
    Refused(ConnectionRefusedReason),
    AcceptedMaxReached,
    Accepted,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum ConnectionRefusedReason {
    AlreadyConnected,
    BadStanding,
    IncompatibleVersion,
    MaxPeerNumberExceeded,
    SelfConnect,

    /// Use for any other reasons, when adding new reasons in the future.
    Other(u8),
}

impl ConnectionRefusedReason {
    pub fn bad_timestamp() -> Self {
        Self::Other(0)
    }
}

impl From<InternalConnectionStatus> for TransferConnectionStatus {
    fn from(value: InternalConnectionStatus) -> Self {
        match value {
            InternalConnectionStatus::Refused(connection_refused_reason) => {
                TransferConnectionStatus::Refused(connection_refused_reason)
            }
            InternalConnectionStatus::AcceptedMaxReached | InternalConnectionStatus::Accepted => {
                TransferConnectionStatus::Accepted
            }
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlockRequestBatch {
    /// Sorted list of most preferred blocks. The first digest is the block
    /// that the peer would prefer to build on top off, if it belongs to the
    /// canonical chain.
    pub known_blocks: Vec<Digest>,

    /// Indicates the maximum allowed number of blocks in the response.
    pub max_response_len: usize,

    /// The block MMR accumulator of the tip of the chain which the node is
    /// syncing towards. Its number of leafs is the block height the node is
    /// syncing towards.
    ///
    /// The receiver needs this value to know which MMR authentication paths to
    /// attach to the blocks in the response. These paths allow the receiver of
    /// a batch of blocks to verify that the received blocks are indeed
    /// ancestors to a given tip.
    pub anchor: MmrAccumulator,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ValidatedBlockRequestByHeight {
    /// The height of the requested block.
    pub height: BlockHeight,

    /// The block MMR accumulator of the tip of the chain which the node is
    /// syncing towards. Its number of leafs is the block height the node is
    /// syncing towards.
    ///
    /// The receiver needs this value to know which MMR authentication path to
    /// attach to the block in the response. This path allows the receiver of
    /// the block to verify that the received block is indeed an ancestor of a
    /// given tip.
    pub anchor: MmrAccumulator,
}

/// A block together with the mutator set accumulator that its transaction
/// kernel commits to, so that the block can be validated by a receiver who does
/// not hold the parent block.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlockWithParentAccumulator {
    pub block: TransferBlock,

    /// The mutator set accumulator after the parent block. Its hash must be
    /// the `mutator_set_hash` of the block's transaction kernel.
    pub parent_accumulator: MutatorSetAccumulator,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlockProposalRequest {
    pub body_mast_hash: Digest,
}

impl BlockProposalRequest {
    pub fn new(body_mast_hash: Digest) -> Self {
        Self { body_mast_hash }
    }
}

#[non_exhaustive]
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, strum::EnumDiscriminants)]
#[strum_discriminants(
    name(PeerMessageKind),
    // strum only forwards attributes of the form `name(...)`; this one is
    // always `#[non_exhaustive]`.
    cfg_attr(all(), non_exhaustive),
    derive(Hash, strum::Display, strum::EnumString, strum::FromRepr),
    doc = "The kind of a [`PeerMessage`], without the payload.",
    doc = "",
    doc = "The variant index is the tag that starts a bincode encoding of the",
    doc = "message, and the variant name is the tag that starts a JSON encoding."
)]
pub enum PeerMessage {
    Handshake {
        magic_value: [u8; 15],
        data: Box<HandshakeData>,
    },
    Block(Box<TransferBlock>),
    BlockNotificationRequest,
    BlockNotification(PeerBlockNotification),
    BlockRequestByHeight(BlockHeight),
    BlockRequestByHash(Digest),

    BlockRequestBatch(BlockRequestBatch),
    BlockResponseBatch(Vec<(TransferBlock, MmrMembershipProof)>),
    UnableToSatisfyBatchRequest,

    SyncChallenge(SyncChallenge),
    SyncChallengeResponse(Box<SyncChallengeResponse>),

    BlockProposalNotification(BlockProposalNotification),

    BlockProposalRequest(BlockProposalRequest),

    BlockProposal(Box<Block>),

    /// Send a full transaction object to a peer.
    Transaction(Box<TransferTransaction>),
    /// Send a notification to a peer, informing it that this node stores the
    /// transaction with digest and timestamp specified in
    /// `TransactionNotification`.
    TransactionNotification(TransactionNotification),
    /// Send a request that this node would like a copy of the transaction with
    /// digest as specified by the argument.
    TransactionRequest(TransactionKernelId),
    PeerListRequest,
    /// (socket address, instance_id)
    PeerListResponse(Vec<(SocketAddr, u128)>),
    /// Inform peer that we are disconnecting them.
    Bye,
    ConnectionStatus(TransferConnectionStatus),
    SyncCoverage(TransferSyncBitMask),

    /// Request a single block by height, along with an MMR authentication
    /// path relative to the request's anchor. Only peers with a version
    /// exceeding 0.15.1 understand this message.
    ///
    /// An unauthenticated block may not be returned as a response to this
    /// message.
    ValidatedBlockRequestByHeight(ValidatedBlockRequestByHeight),
    /// Response to [`PeerMessage::ValidatedBlockRequestByHeight`]: the block
    /// together with an MMR authentication path relative to the request's
    /// anchor, like the elements of a [`PeerMessage::BlockResponseBatch`].
    ValidatedBlock(Box<(TransferBlock, MmrMembershipProof)>),

    /// Send a notification to a peer, informing it that this node stores the
    /// link transaction with the id specified in the notification. Only peers
    /// with a version exceeding 0.16.0 understand this message.
    LinkTxNotification(LinkTxNotification),

    /// Send a request that this node would like a copy of the link transaction
    /// with the given ID.
    LinkTxRequest(TransactionKernelId),

    /// Send a full link transaction object to a peer.
    LinkTx(Box<TransferLinkTx>),

    /// Notify a peer of a new block by its header and a witness to the block
    /// hash, so that the receiver can verify the proof of work before
    /// requesting the block. Peers with a version exceeding 0.19.0 send and
    /// understand this message in place of [`PeerMessage::BlockNotification`].
    BlockNotificationWithPowWitness(Box<BlockHeaderWithBlockHashWitness>),

    /// Request the receiver's tip together with the mutator set accumulator
    /// after its parent, for validating the tip without the parent block.
    /// Answered with [`PeerMessage::TipWithParentAccumulator`] if the receiver
    /// holds that accumulator. Only peers with a version exceeding 0.19.0
    /// understand this message.
    TipWithParentAccumulatorRequest,

    /// Response to [`PeerMessage::TipWithParentAccumulatorRequest`].
    TipWithParentAccumulator(Box<BlockWithParentAccumulator>),

    /// Request one frame of the receiver's archival mutator set as of a
    /// block, paid for with proof of work. Punished on receipt.
    ArchivalMutatorSetRequest(ArchivalMutatorSetRequest),

    /// Response to [`PeerMessage::ArchivalMutatorSetRequest`].
    ArchivalMutatorSet(Box<ArchivalMutatorSetFrame>),

    /// Request a [`PeerMessage::BlockProposalNotification`] of the receiver's
    /// current block proposal, if it has one. Only peers with a version
    /// exceeding 0.19.3 understand this message.
    BlockProposalNotificationRequest,

    /// Request a block without its proof. Answered with
    /// [`PeerMessage::BlockKernel`] if the receiver knows the block. Only peers
    /// with a version exceeding 0.21.0 understand this message.
    BlockKernelRequestByHash(Digest),

    /// Response to [`PeerMessage::BlockKernelRequestByHash`].
    BlockKernel(Box<TransferBlockKernel>),

    /// Like [`PeerMessage::ValidatedBlockRequestByHeight`], for a block without
    /// its proof. Only peers with a version exceeding 0.21.0 understand this
    /// message.
    ValidatedBlockKernelRequestByHeight(ValidatedBlockRequestByHeight),

    /// Response to [`PeerMessage::ValidatedBlockKernelRequestByHeight`]: the
    /// block without its proof, together with an MMR authentication path
    /// relative to the request's anchor.
    ValidatedBlockKernel(Box<(TransferBlockKernel, MmrMembershipProof)>),
    // New variants must be added here at the bottom to be backwards compatible.
}

impl PeerMessageKind {
    /// The kind of message that a bincode frame carries, given the variant
    /// index that starts the frame.
    pub fn from_bincode_tag(tag: u32) -> Option<Self> {
        Self::from_repr(usize::try_from(tag).ok()?)
    }

    /// Upper bound on the bincode size of a message of this kind, or `None`
    /// if only the frame limit of the transport applies.
    ///
    /// The bounds leave room for the largest message consensus allows. A block
    /// has at most one million field elements, nine bytes each as bincode, and
    /// a sync challenge response carries 22 blocks. A transaction can carry a
    /// proof collection with a proof per input, each around a megabyte.
    pub fn max_frame_length(self) -> Option<usize> {
        const KIB: usize = 1024;
        const MIB: usize = 1024 * KIB;

        let limit = match self {
            Self::Handshake
            | Self::BlockNotificationRequest
            | Self::BlockNotification
            | Self::BlockRequestByHeight
            | Self::BlockRequestByHash
            | Self::BlockKernelRequestByHash
            | Self::ValidatedBlockKernelRequestByHeight
            | Self::UnableToSatisfyBatchRequest
            | Self::SyncChallenge
            | Self::BlockProposalNotification
            | Self::BlockProposalRequest
            | Self::BlockProposalNotificationRequest
            | Self::TransactionNotification
            | Self::TransactionRequest
            | Self::PeerListRequest
            | Self::Bye
            | Self::ConnectionStatus
            | Self::ValidatedBlockRequestByHeight
            | Self::LinkTxNotification
            | Self::LinkTxRequest
            | Self::BlockNotificationWithPowWitness
            | Self::TipWithParentAccumulatorRequest
            | Self::ArchivalMutatorSetRequest => 64 * KIB,
            Self::BlockRequestBatch | Self::PeerListResponse | Self::SyncCoverage => 2 * MIB,
            Self::Block
            | Self::BlockKernel
            | Self::ValidatedBlockKernel
            | Self::BlockProposal
            | Self::ValidatedBlock
            | Self::TipWithParentAccumulator => 20 * MIB,
            Self::LinkTx => 64 * MIB,
            Self::ArchivalMutatorSet => 65 * MIB,
            Self::Transaction | Self::SyncChallengeResponse => 270 * MIB,
            Self::BlockResponseBatch => return None,
        };

        Some(limit)
    }
}

impl PeerMessage {
    pub fn get_type(&self) -> String {
        match self {
            PeerMessage::Handshake { .. } => "handshake",
            PeerMessage::Block(_) => "block",
            PeerMessage::TipWithParentAccumulator(_) => "tip with parent accumulator",
            PeerMessage::BlockNotificationRequest => "block notification request",
            PeerMessage::BlockNotification(_) => "block notification",
            PeerMessage::BlockNotificationWithPowWitness(_) => {
                "block notification with pow witness"
            }
            PeerMessage::BlockRequestByHeight(_) => "block req by height",
            PeerMessage::BlockRequestByHash(_) => "block req by hash",
            PeerMessage::TipWithParentAccumulatorRequest => "tip with parent accumulator req",
            PeerMessage::ArchivalMutatorSetRequest(_) => "archival mutator set req",
            PeerMessage::ArchivalMutatorSet(_) => "archival mutator set",
            PeerMessage::BlockRequestBatch(_) => "block req batch",
            PeerMessage::BlockResponseBatch(_) => "block resp batch",
            PeerMessage::BlockKernelRequestByHash(_) => "block kernel req by hash",
            PeerMessage::BlockKernel(_) => "block kernel",
            PeerMessage::ValidatedBlockKernelRequestByHeight(_) => {
                "validated block kernel req by height"
            }
            PeerMessage::ValidatedBlockKernel(_) => "validated block kernel",
            PeerMessage::Transaction(_) => "send",
            PeerMessage::TransactionNotification(_) => "transaction notification",
            PeerMessage::TransactionRequest(_) => "transaction request",
            PeerMessage::PeerListRequest => "peer list req",
            PeerMessage::PeerListResponse(_) => "peer list resp",
            PeerMessage::Bye => "bye",
            PeerMessage::ConnectionStatus(_) => "connection status",
            PeerMessage::BlockProposalNotification(_) => "block proposal notification",
            PeerMessage::BlockProposalRequest(_) => "block proposal request",
            PeerMessage::BlockProposalNotificationRequest => "block proposal notification request",
            PeerMessage::BlockProposal(_) => "block proposal",
            PeerMessage::UnableToSatisfyBatchRequest => "unable to satisfy batch request",
            PeerMessage::SyncChallenge(_) => "sync challenge",
            PeerMessage::SyncChallengeResponse(_) => "sync challenge response",
            PeerMessage::SyncCoverage(_) => "sync coverage",
            PeerMessage::ValidatedBlockRequestByHeight(_) => "validated block req by height",
            PeerMessage::ValidatedBlock(_) => "validated block",
            PeerMessage::LinkTxNotification(_) => "link tx notification",
            PeerMessage::LinkTxRequest(_) => "link tx request",
            PeerMessage::LinkTx(_) => "link tx",
        }
        .to_string()
    }

    pub fn ignore_when_not_sync(&self) -> bool {
        match self {
            PeerMessage::Handshake { .. } => false,
            PeerMessage::Block(_) => false,
            PeerMessage::TipWithParentAccumulator(_) => false,
            PeerMessage::BlockNotificationRequest => false,
            PeerMessage::BlockNotification(_) => false,
            PeerMessage::BlockNotificationWithPowWitness(_) => false,
            PeerMessage::BlockRequestByHeight(_) => false,
            PeerMessage::BlockRequestByHash(_) => false,
            PeerMessage::TipWithParentAccumulatorRequest => false,
            PeerMessage::ArchivalMutatorSetRequest(_) => false,
            PeerMessage::ArchivalMutatorSet(_) => false,
            PeerMessage::BlockRequestBatch(_) => false,
            PeerMessage::BlockResponseBatch(_) => true,
            PeerMessage::BlockKernelRequestByHash(_) => false,
            PeerMessage::BlockKernel(_) => false,
            PeerMessage::ValidatedBlockKernelRequestByHeight(_) => false,
            PeerMessage::ValidatedBlockKernel(_) => true,
            PeerMessage::Transaction(_) => false,
            PeerMessage::TransactionNotification(_) => false,
            PeerMessage::TransactionRequest(_) => false,
            PeerMessage::PeerListRequest => false,
            PeerMessage::PeerListResponse(_) => false,
            PeerMessage::Bye => false,
            PeerMessage::ConnectionStatus(_) => false,
            PeerMessage::BlockProposalNotification(_) => false,
            PeerMessage::BlockProposalRequest(_) => false,
            PeerMessage::BlockProposalNotificationRequest => false,
            PeerMessage::BlockProposal(_) => false,
            PeerMessage::UnableToSatisfyBatchRequest => true,
            PeerMessage::SyncChallenge(_) => false,
            PeerMessage::SyncChallengeResponse(_) => false,
            PeerMessage::SyncCoverage(_) => true,
            PeerMessage::ValidatedBlockRequestByHeight(_) => false,
            PeerMessage::ValidatedBlock(_) => true,
            PeerMessage::LinkTxNotification(_) => false,
            PeerMessage::LinkTxRequest(_) => false,
            PeerMessage::LinkTx(_) => false,
        }
    }

    /// Function to filter out messages that should not be handled while the client is syncing
    pub fn ignore_during_sync(&self) -> bool {
        match self {
            PeerMessage::Handshake { .. } => false,
            PeerMessage::Block(_) => false,
            PeerMessage::TipWithParentAccumulator(_) => false,
            PeerMessage::BlockNotificationRequest => false,
            PeerMessage::BlockNotification(_) => false,
            PeerMessage::BlockNotificationWithPowWitness(_) => false,
            PeerMessage::BlockRequestByHeight(_) => false,
            PeerMessage::BlockRequestByHash(_) => false,
            PeerMessage::TipWithParentAccumulatorRequest => false,
            PeerMessage::ArchivalMutatorSetRequest(_) => true,
            PeerMessage::ArchivalMutatorSet(_) => false,
            PeerMessage::BlockRequestBatch(_) => false,
            PeerMessage::BlockResponseBatch(_) => false,
            PeerMessage::BlockKernelRequestByHash(_) => false,
            PeerMessage::BlockKernel(_) => false,
            PeerMessage::ValidatedBlockKernelRequestByHeight(_) => false,
            PeerMessage::ValidatedBlockKernel(_) => false,
            PeerMessage::Transaction(_) => true,
            PeerMessage::TransactionNotification(_) => false,
            PeerMessage::TransactionRequest(_) => false,
            PeerMessage::PeerListRequest => false,
            PeerMessage::PeerListResponse(_) => false,
            PeerMessage::Bye => false,
            PeerMessage::ConnectionStatus(_) => false,
            PeerMessage::BlockProposalNotification(_) => true,
            PeerMessage::BlockProposalRequest(_) => true,
            PeerMessage::BlockProposalNotificationRequest => true,
            PeerMessage::BlockProposal(_) => true,
            PeerMessage::UnableToSatisfyBatchRequest => false,
            PeerMessage::SyncChallenge(_) => false,
            PeerMessage::SyncChallengeResponse(_) => false,
            PeerMessage::SyncCoverage(_) => false,
            PeerMessage::ValidatedBlockRequestByHeight(_) => false,
            PeerMessage::ValidatedBlock(_) => false,
            PeerMessage::LinkTxNotification(_) => true,
            PeerMessage::LinkTxRequest(_) => true,
            PeerMessage::LinkTx(_) => true,
        }
    }

    /// Function to filter out messages that should be ignored when all state
    /// updates have been paused.
    pub fn ignore_on_freeze(&self) -> bool {
        match self {
            PeerMessage::Handshake { .. } => false,
            PeerMessage::Block(_) => true,
            PeerMessage::TipWithParentAccumulator(_) => true,
            PeerMessage::BlockNotificationRequest => true,
            PeerMessage::BlockNotification(_) => true,
            PeerMessage::BlockNotificationWithPowWitness(_) => true,
            PeerMessage::BlockRequestByHeight(_) => true,
            PeerMessage::BlockRequestByHash(_) => true,
            PeerMessage::TipWithParentAccumulatorRequest => true,
            PeerMessage::ArchivalMutatorSetRequest(_) => true,
            PeerMessage::ArchivalMutatorSet(_) => true,
            PeerMessage::BlockRequestBatch(_) => true,
            PeerMessage::BlockResponseBatch(_) => true,
            PeerMessage::BlockKernelRequestByHash(_) => true,
            PeerMessage::BlockKernel(_) => true,
            PeerMessage::ValidatedBlockKernelRequestByHeight(_) => true,
            PeerMessage::ValidatedBlockKernel(_) => true,
            PeerMessage::UnableToSatisfyBatchRequest => true,
            PeerMessage::SyncChallenge(_) => true,
            PeerMessage::SyncChallengeResponse(_) => true,
            PeerMessage::BlockProposalNotification(_) => true,
            PeerMessage::BlockProposalRequest(_) => true,
            PeerMessage::BlockProposalNotificationRequest => true,
            PeerMessage::BlockProposal(_) => true,
            PeerMessage::Transaction(_) => true,
            PeerMessage::TransactionNotification(_) => true,
            PeerMessage::TransactionRequest(_) => true,
            PeerMessage::PeerListRequest => false,
            PeerMessage::PeerListResponse(_) => false,
            PeerMessage::Bye => false,
            PeerMessage::ConnectionStatus(_) => false,
            PeerMessage::SyncCoverage(_) => true,
            PeerMessage::ValidatedBlockRequestByHeight(_) => true,
            PeerMessage::ValidatedBlock(_) => true,
            PeerMessage::LinkTxNotification(_) => true,
            PeerMessage::LinkTxRequest(_) => true,
            PeerMessage::LinkTx(_) => true,
        }
    }
}

/// `MutablePeerState` contains information about the peer's blockchain state.
/// Under normal conditions, this information varies across time.
#[derive(Clone, Debug)]
pub struct MutablePeerState {
    pub highest_shared_block_height: BlockHeight,
    pub fork_reconciliation_blocks: Vec<Block>,

    /// When the parent of the last of the fork reconciliation blocks was
    /// requested.
    pub parent_requested: Option<Timestamp>,

    /// The hashes of the blocks whose proofs were requested from this peer.
    pub proofs_requested: HashSet<Digest>,

    /// Set when an archival mutator set is being downloaded from this peer.
    pub archival_mutator_set_download: Option<ArchivalMutatorSetDownload>,

    /// When this peer was asked for its tip with the parent's mutator set
    /// accumulator, if it has not answered.
    pub tip_requested: Option<Timestamp>,
}

impl MutablePeerState {
    pub fn new(block_height: BlockHeight) -> Self {
        Self {
            highest_shared_block_height: block_height,
            fork_reconciliation_blocks: vec![],
            parent_requested: None,
            proofs_requested: HashSet::new(),
            archival_mutator_set_download: None,
            tip_requested: None,
        }
    }
}

/// Request for blocks that make it plausible that a peer's claimed tip has the
/// work it claims. Only peers up to version 0.21.0 send it.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncChallenge {
    pub tip_digest: Digest,

    /// Block heights of the child blocks, for which the peer must respond with
    /// (parent, child) blocks. Assumed to be ordered from small to big.
    pub challenges: [BlockHeight; SYNC_CHALLENGE_NUM_BLOCK_PAIRS],
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncChallengeResponse {
    /// (parent, child) blocks. blocks are assumed to be ordered from small to
    /// big block height.
    pub blocks: Box<[(TransferBlock, TransferBlock); SYNC_CHALLENGE_NUM_BLOCK_PAIRS]>,

    /// Membership proof of the child blocks, relative to the tip-MMR (after
    /// appending digest of tip). Must match ordering of blocks.
    pub membership_proofs: [MmrMembershipProof; SYNC_CHALLENGE_NUM_BLOCK_PAIRS],

    pub tip_parent: TransferBlock,
    pub tip: TransferBlock,

    /// Pow-witnesses from tip and X blocks back, in reverse-chronological
    /// order. So a witness to the `tip` hash should be the 1st element in this
    /// array.
    pub pow_witnesses: Box<[BlockHeaderWithBlockHashWitness; SYNC_CHALLENGE_POW_WITNESS_LENGTH]>,
}

#[cfg(any(feature = "mock-rpc", test))]
impl rand::distr::Distribution<NegativePeerSanction> for rand::distr::StandardUniform {
    fn sample<R: Rng + ?Sized>(&self, rng: &mut R) -> NegativePeerSanction {
        match rng.random_range(0..<NegativePeerSanction as strum::EnumCount>::COUNT) {
            0 => NegativePeerSanction::InvalidBlock((rng.random(), rng.random())),
            1 => NegativePeerSanction::DifferentGenesis,
            2 => NegativePeerSanction::ForkResolutionError((
                rng.random(),
                rng.random(),
                rng.random(),
            )),
            3 => NegativePeerSanction::InvalidSyncChallengeResponse,

            4 => NegativePeerSanction::InvalidSyncChallenge,
            5 => NegativePeerSanction::InvalidSyncChallengeResponse,
            6 => NegativePeerSanction::TimedOutSyncChallengeResponse,
            7 => NegativePeerSanction::UnexpectedSyncChallengeResponse,
            8 => NegativePeerSanction::FishyPowEvolutionChallengeResponse,
            9 => NegativePeerSanction::FishyDifficultiesChallengeResponse,

            10 => NegativePeerSanction::FloodPeerListResponse,
            11 => NegativePeerSanction::BlockRequestUnknownHeight,

            12 => NegativePeerSanction::InvalidMessage,
            13 => NegativePeerSanction::NonMinedTransactionHasCoinbase,
            14 => NegativePeerSanction::TooShortBlockBatch,
            15 => NegativePeerSanction::ReceivedBatchBlocksOutsideOfSync,
            16 => NegativePeerSanction::BatchBlocksInvalidStartHeight,
            17 => NegativePeerSanction::BatchBlocksUnknownRequest,
            18 => NegativePeerSanction::BatchBlocksRequestEmpty,
            19 => NegativePeerSanction::BatchBlocksRequestTooManyDigests,

            20 => NegativePeerSanction::InvalidTransaction,
            21 => NegativePeerSanction::UnconfirmableTransaction,
            22 => NegativePeerSanction::TransactionWithNegativeFee,
            23 => NegativePeerSanction::DoubleSpendingTransaction,
            24 => NegativePeerSanction::CannotApplyTransactionToMutatorSet,

            25 => NegativePeerSanction::InvalidBlockMmrAuthentication,

            26 => NegativePeerSanction::InvalidTransferBlock,

            27 => NegativePeerSanction::BlockProposalNotFound,
            28 => NegativePeerSanction::InvalidBlockProposal,
            29 => NegativePeerSanction::NonFavorableBlockProposal,
            30 => NegativePeerSanction::BlockProposalFromBlockedPeer,

            31 => NegativePeerSanction::UnwantedMessage,

            32 => NegativePeerSanction::NoStandingFoundMaybeCrash,

            33 => NegativePeerSanction::ReceivedSyncChallenge,
            34 => NegativePeerSanction::UnrelayableTransaction,

            35 => NegativePeerSanction::OversizedAnnouncement,
            36 => NegativePeerSanction::OversizedBlock,
            37 => NegativePeerSanction::RequestForUnknownBlock,
            38 => NegativePeerSanction::RequestForGenesisBlock,

            39 => NegativePeerSanction::MissingLustrationAnnouncement,
            40 => NegativePeerSanction::LustrationsWouldMakeCounterNegative,

            41 => NegativePeerSanction::InvalidSyncCoverage,
            42 => NegativePeerSanction::StalledRequest,
            43 => NegativePeerSanction::ExcessiveBlockRequests,
            44 => NegativePeerSanction::ArchivalMutatorSetRequest(rng.random_range(1..=100)),
            45 => NegativePeerSanction::InvalidArchivalMutatorSet,

            _ => unreachable!(),
        }
    }
}

#[cfg(any(feature = "mock-rpc", test))]
impl rand::distr::Distribution<PositivePeerSanction> for rand::distr::StandardUniform {
    fn sample<R: Rng + ?Sized>(&self, rng: &mut R) -> PositivePeerSanction {
        match rng.random_range(0..<PositivePeerSanction as strum::EnumCount>::COUNT) {
            0 => PositivePeerSanction::ValidBlocks(rng.random_range(0_usize..1000)),
            1 => PositivePeerSanction::NewBlockProposal,
            _ => unreachable!(),
        }
    }
}

#[cfg(any(test, feature = "mock-rpc"))]
impl rand::distr::Distribution<PeerStanding> for rand::distr::StandardUniform {
    fn sample<R: Rng + ?Sized>(&self, rng: &mut R) -> PeerStanding {
        let punishment_time =
            SystemTime::UNIX_EPOCH + std::time::Duration::from_millis(rng.next_u64() >> 20);
        let punishment_sanction = rng.random();
        let reward_time =
            SystemTime::UNIX_EPOCH + std::time::Duration::from_millis(rng.next_u64() >> 20);
        let reward_sanction = rng.random();
        PeerStanding {
            standing: rng.random(),
            latest_punishment: if rng.random_bool(0.5) {
                Some((punishment_sanction, punishment_time))
            } else {
                None
            },
            latest_reward: if rng.random_bool(0.5) {
                Some((reward_sanction, reward_time))
            } else {
                None
            },
            peer_tolerance: rng.random(),
        }
    }
}

/// Test-support constructor for [`PeerStanding`] with explicit fields.
#[cfg(any(test, feature = "test-helpers"))]
impl PeerStanding {
    pub fn init(
        standing: i32,
        latest_punishment: Option<(NegativePeerSanction, SystemTime)>,
        latest_reward: Option<(PositivePeerSanction, SystemTime)>,
        peer_tolerance: i32,
    ) -> PeerStanding {
        Self {
            standing,
            latest_punishment,
            latest_reward,
            peer_tolerance,
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use bincode::Options;
    use proptest::prop_assert;
    use proptest::prop_assert_eq;
    use rand::RngExt;
    use rand::rng;
    use test_strategy::proptest;

    use super::*;

    #[test]
    fn archival_mutator_set_request_sanctions_sum_to_the_whole_download() {
        for frames in 1..=100u64 {
            let per_frame = NegativePeerSanction::ArchivalMutatorSetRequest(frames).severity();
            let whole = per_frame * i32::try_from(frames).unwrap();
            assert!(whole <= -500, "{frames} frames cost {whole}");
            assert!(whole > -500 - i32::try_from(frames).unwrap());
        }
        assert_eq!(
            -500,
            NegativePeerSanction::ArchivalMutatorSetRequest(0).severity()
        );
    }

    #[test]
    fn message_kinds_are_the_tags_on_the_wire() {
        let messages = [
            PeerMessage::Bye,
            PeerMessage::BlockRequestByHeight(BlockHeight::genesis()),
            PeerMessage::TipWithParentAccumulatorRequest,
            PeerMessage::ArchivalMutatorSetRequest(ArchivalMutatorSetRequest {
                block_hash: Digest::default(),
                nonce: Digest::default(),
                offset: 0,
            }),
            PeerMessage::BlockProposalNotificationRequest,
            PeerMessage::BlockKernelRequestByHash(Digest::default()),
            PeerMessage::ValidatedBlockKernelRequestByHeight(ValidatedBlockRequestByHeight {
                height: BlockHeight::genesis(),
                anchor: MmrAccumulator::init(vec![], 0),
            }),
        ];
        let expected = [
            PeerMessageKind::Bye,
            PeerMessageKind::BlockRequestByHeight,
            PeerMessageKind::TipWithParentAccumulatorRequest,
            PeerMessageKind::ArchivalMutatorSetRequest,
            PeerMessageKind::BlockProposalNotificationRequest,
            PeerMessageKind::BlockKernelRequestByHash,
            PeerMessageKind::ValidatedBlockKernelRequestByHeight,
        ];
        for (message, kind) in messages.into_iter().zip(expected) {
            let bincode = bincode::DefaultOptions::new().serialize(&message).unwrap();
            let tag = bincode::DefaultOptions::new()
                .deserialize_from::<_, u32>(bincode.as_slice())
                .unwrap();
            assert_eq!(Some(kind), PeerMessageKind::from_bincode_tag(tag));

            let json = serde_json::to_string(&message).unwrap();
            assert!(json.contains(&format!("\"{kind}\"")), "{json}");
        }
    }

    /// Build a standing that was punished into the given value, `ago` in the
    /// past.
    fn punished(standing: i32, tolerance: u16, ago: Duration) -> PeerStanding {
        PeerStanding {
            standing,
            latest_punishment: Some((
                NegativePeerSanction::InvalidBlock((0u64.into(), Digest::default())),
                SystemTime::now() - ago,
            )),
            latest_reward: None,
            peer_tolerance: i32::from(tolerance),
        }
    }

    #[test]
    fn a_fresh_sanction_does_not_decay() {
        let standing = punished(-1000, 1000, Duration::from_secs(0));
        assert_eq!(-1000, standing.standing_now());
        assert!(standing.is_bad());
    }

    #[test]
    fn negative_standing_halves_every_half_life() {
        let tolerance = 1000;
        for (half_lives, expected) in [(1, -500), (2, -250), (3, -125)] {
            let standing = punished(
                -1000,
                tolerance,
                STANDING_HALF_LIFE * half_lives + Duration::from_secs(60),
            );
            assert_eq!(
                expected,
                standing.standing_now(),
                "after {half_lives} half-lives"
            );
        }
    }

    #[test]
    fn a_banned_peer_is_admitted_after_one_half_life() {
        let just_banned = punished(-1000, 1000, Duration::from_secs(0));
        assert!(just_banned.is_bad());

        let served = punished(-1000, 1000, STANDING_HALF_LIFE + Duration::from_secs(60));
        assert!(!served.is_bad(), "standing should have halved to -500");
    }

    #[test]
    fn reading_the_standing_does_not_compound_the_decay() {
        let standing = punished(-1000, 1000, STANDING_HALF_LIFE + Duration::from_secs(60));
        assert_eq!(standing.standing_now(), standing.standing_now());
        assert_eq!(-1000, standing.standing, "the stored value is untouched");
    }

    #[test]
    fn a_new_sanction_is_added_to_the_decayed_standing_not_the_read_standing() {
        let mut standing = punished(-1000, 1000, STANDING_HALF_LIFE + Duration::from_secs(60));
        let sanction = NegativePeerSanction::InvalidBlock((0u64.into(), Digest::default()));
        let severity = sanction.severity();

        let _ = standing.sanction(PeerSanction::Negative(sanction));

        assert_eq!(-500 + severity, standing.standing);
    }

    #[test]
    fn positive_standing_does_not_decay() {
        let mut standing = PeerStanding::new(1000);
        standing.standing = 500;
        standing.latest_punishment = Some((
            NegativePeerSanction::InvalidBlock((0u64.into(), Digest::default())),
            SystemTime::now() - STANDING_HALF_LIFE * 10,
        ));

        assert_eq!(500, standing.standing_now());
    }

    #[proptest]
    fn decay_moves_negative_standing_toward_zero(
        #[strategy(1u16..=u16::MAX)] tolerance: u16,
        #[strategy(1..=i32::from(#tolerance))] penalty: i32,
        #[strategy(0u32..100_000)] hours_elapsed: u32,
    ) {
        let standing = punished(
            -penalty,
            tolerance,
            Duration::from_secs(3600) * hours_elapsed,
        );
        let now = standing.standing_now();

        prop_assert!(now <= 0, "decay must not manufacture positive standing");
        prop_assert!(
            now >= standing.standing,
            "decay must not make standing more negative"
        );
    }

    #[proptest]
    fn decay_is_monotonic_in_elapsed_time(
        #[strategy(1u16..=u16::MAX)] tolerance: u16,
        #[strategy(1..=i32::from(#tolerance))] penalty: i32,
        #[strategy(0u32..50_000)] earlier_hours: u32,
        #[strategy(0u32..50_000)] extra_hours: u32,
    ) {
        let hour = Duration::from_secs(3600);
        let earlier = punished(-penalty, tolerance, hour * earlier_hours);
        let later = punished(-penalty, tolerance, hour * (earlier_hours + extra_hours));

        prop_assert!(earlier.standing_now() <= later.standing_now());
    }

    #[proptest]
    fn standing_now_is_idempotent(
        #[strategy(1u16..=u16::MAX)] tolerance: u16,
        #[strategy(1..=i32::from(#tolerance))] penalty: i32,
        #[strategy(0u32..100_000)] hours_elapsed: u32,
    ) {
        let standing = punished(
            -penalty,
            tolerance,
            Duration::from_secs(3600) * hours_elapsed,
        );

        prop_assert_eq!(standing.standing_now(), standing.standing_now());
    }

    #[proptest]
    fn realising_decay_idempotency(
        #[strategy(1u16..=u16::MAX)] tolerance: u16,
        #[strategy(1..=i32::from(#tolerance))] penalty: i32,
        #[strategy(0u32..100_000)] hours_elapsed: u32,
    ) {
        let mut once = punished(
            -penalty,
            tolerance,
            Duration::from_secs(3600) * hours_elapsed,
        );
        once.realise_decay();

        let mut twice = once;
        twice.realise_decay();

        prop_assert_eq!(once.standing, twice.standing);
    }

    #[proptest]
    fn crash_never_improves_standing(
        #[strategy(1u16..=u16::MAX)] tolerance: u16,
        #[strategy(1..=i32::from(#tolerance))] penalty: i32,
        #[strategy(0u32..100_000)] hours_elapsed: u32,
    ) {
        let mut standing = punished(
            -penalty,
            tolerance,
            Duration::from_secs(3600) * hours_elapsed,
        );
        let before = standing.standing_now();

        let _ = standing.sanction(PeerSanction::Negative(
            NegativePeerSanction::NoStandingFoundMaybeCrash,
        ));

        prop_assert!(
            standing.standing_now() <= before,
            "standing went from {} to {}",
            before,
            standing.standing_now()
        );
    }

    #[test]
    fn a_backwards_clock_does_not_clear_a_sanction() {
        let mut standing = punished(-1000, 1000, Duration::from_secs(0));
        standing.latest_punishment = standing
            .latest_punishment
            .map(|(s, _)| (s, SystemTime::now() + Duration::from_secs(60 * 60)));

        assert_eq!(-1000, standing.standing_now());
        assert!(standing.is_bad());
    }

    #[test]
    fn many_half_lives_decay_negative_standing_towards_zero() {
        let standing = punished(-1000, 1000, Duration::from_secs(10_000 * 24 * 24 * 60));
        assert_eq!(0, standing.standing_now());
    }

    #[test]
    fn random_negative_peer_sanction_does_not_crash() {
        println!(
            "FYI the number of variants in NegativePeerSanction is {}",
            <NegativePeerSanction as strum::EnumCount>::COUNT
        );
        for _ in 0..200 {
            let _nps = rng().random::<NegativePeerSanction>();
        }
    }
}
