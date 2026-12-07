//! What an overlay protocol needs to know about the chain.
//!
//! A protocol reads only the parts of a block that can open or close its
//! state: the announcements, the outputs with the AOCL leafs they became, the
//! inputs' absolute index sets, and what a wallet needs to find the guesser's
//! and the composer's rewards. [`ObservedBlock`] holds exactly those.

use neptune_consensus::block::block_kernel::BlockKernel;
use neptune_consensus::block::guesser_receiver_data::GuesserReceiverData;
use neptune_consensus::block::Block;
use neptune_consensus::transaction::announcement::Announcement;
use neptune_consensus::transaction::utxo::Utxo;
use neptune_mutator_set::addition_record::AdditionRecord;
use neptune_mutator_set::commit;
use neptune_mutator_set::removal_record::absolute_index_set::AbsoluteIndexSet;
use neptune_primitives::block_height::BlockHeight;
use neptune_primitives::timestamp::Timestamp;
use tasm_lib::prelude::Digest;
use tasm_lib::prelude::Tip5;
use tasm_lib::twenty_first::util_types::mmr::mmr_trait::Mmr;

/// A block identifier: its height and its hash.
///
/// The height orders blocks, which rollback and pruning need. The hash
/// distinguishes blocks at the same height on different branches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(any(test, feature = "arbitrary-impls"), derive(arbitrary::Arbitrary))]
pub struct BlockId {
    pub height: BlockHeight,
    pub hash: Digest,
}

/// What an overlay protocol needs to know about one block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedBlock {
    pub id: BlockId,
    pub parent: Digest,
    pub timestamp: Timestamp,

    /// The number of AOCL leafs before this block, so that output `i` of the
    /// block's transaction became leaf `first_leaf_index + i`.
    pub first_leaf_index: u64,

    pub announcements: Vec<Announcement>,

    /// The transaction's outputs, in order.
    pub outputs: Vec<AdditionRecord>,

    /// The absolute index sets of the transaction's inputs.
    pub spent: Vec<AbsoluteIndexSet>,

    /// Whom the guesser's reward is for: the guesser's UTXOs are locked to
    /// this lock script hash and committed to this receiver digest.
    pub guesser_receiver_data: GuesserReceiverData,

    /// The guesser's UTXOs, in order. They come after the transaction's
    /// outputs, so that UTXO `j` became leaf
    /// `first_leaf_index + outputs.len() + j`, and their sender randomness is
    /// the block's hash.
    pub guesser_utxos: Vec<Utxo>,
}

impl ObservedBlock {
    /// What an overlay protocol needs from the block with hash `hash` and
    /// kernel `kernel`, or `None` if the kernel contradicts itself: if its
    /// accumulator counts fewer leafs than its transaction has outputs, or its
    /// fee is negative.
    pub fn from_kernel(hash: Digest, kernel: &BlockKernel) -> Option<Self> {
        let header = &kernel.header;
        let transaction = &kernel.body.transaction_kernel;

        // The body's accumulator counts the transaction's outputs but not the
        // guesser's, which come after them.
        let first_leaf_index = kernel
            .body
            .mutator_set_accumulator_without_guesser_fees()
            .aocl
            .num_leafs()
            .checked_sub(transaction.outputs.len() as u64)?;

        Some(Self {
            id: BlockId {
                height: header.height,
                hash,
            },
            parent: header.prev_block_digest,
            timestamp: header.timestamp,
            first_leaf_index,
            announcements: transaction.announcements.clone(),
            outputs: transaction.outputs.clone(),
            spent: transaction
                .inputs
                .iter()
                .map(|input| input.absolute_indices)
                .collect(),
            guesser_receiver_data: header.guesser_receiver_data,
            guesser_utxos: kernel.guesser_fee_utxos().ok()?,
        })
    }

    /// The guesser's UTXOs, each with its addition record and the AOCL leaf
    /// it became.
    pub fn guesser_outputs(&self) -> impl Iterator<Item = (u64, AdditionRecord, &Utxo)> + '_ {
        let first = self.first_leaf_index + self.outputs.len() as u64;
        self.guesser_utxos.iter().enumerate().map(move |(j, utxo)| {
            let addition_record = commit(
                Tip5::hash(utxo),
                self.id.hash,
                self.guesser_receiver_data.receiver_digest,
            );
            (first + j as u64, addition_record, utxo)
        })
    }
}

impl From<&Block> for ObservedBlock {
    fn from(block: &Block) -> Self {
        Self::from_kernel(block.hash(), &block.kernel).expect("a block is consistent")
    }
}

#[cfg(test)]
impl ObservedBlock {
    /// A block with this identity, parent, first AOCL leaf index and
    /// transaction kernel, and no guesser reward.
    pub(crate) fn new(
        id: BlockId,
        parent: Digest,
        first_leaf_index: u64,
        kernel: &neptune_consensus::transaction::transaction_kernel::TransactionKernel,
    ) -> Self {
        Self {
            id,
            parent,
            timestamp: kernel.timestamp,
            first_leaf_index,
            announcements: kernel.announcements.clone(),
            outputs: kernel.outputs.clone(),
            spent: kernel
                .inputs
                .iter()
                .map(|input| input.absolute_indices)
                .collect(),
            guesser_receiver_data: GuesserReceiverData {
                receiver_digest: Digest::default(),
                lock_script_hash: Digest::default(),
            },
            guesser_utxos: vec![],
        }
    }
}
