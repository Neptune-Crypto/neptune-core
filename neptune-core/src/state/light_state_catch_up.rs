use libp2p::PeerId;
use neptune_primitives::block_height::BlockHeight;
use neptune_primitives::timestamp::Timestamp;
use tasm_lib::twenty_first::prelude::Mmr;
use tasm_lib::twenty_first::util_types::mmr::mmr_accumulator::MmrAccumulator;

/// The download of all blocks from a light node's tip to the tip of a peer.
#[derive(Debug, Clone)]
pub(crate) struct LightStateCatchUp {
    /// The peer that the blocks are downloaded from.
    pub(crate) peer: PeerId,

    /// The block MMR of the chain that ends with the peer's tip, which must be
    /// valid. Contains the tip itself.
    pub(crate) anchor: MmrAccumulator,

    /// When blocks were last requested.
    pub(crate) requested_at: Timestamp,
}

impl LightStateCatchUp {
    /// The height of the peer's tip.
    pub(crate) fn target_height(&self) -> BlockHeight {
        BlockHeight::from(self.anchor.num_leafs() - 1)
    }

    /// Whether the peer has taken too long to send the requested blocks.
    pub(crate) fn is_stalled(&self, now: Timestamp) -> bool {
        const TIMEOUT: Timestamp = Timestamp::minutes(2);
        now - self.requested_at > TIMEOUT
    }
}
