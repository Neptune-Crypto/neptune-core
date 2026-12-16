//! The mutator set at the tip and at its nearest ancestors.
//!
//! Lets the node admit a transaction built against a block that is no longer
//! the tip: its removal records are checked against the mutator set they were
//! built for, then brought forward to the tip to confirm that no input was
//! spent in between.
//!
//! Derived from blocks as they become the tip, so it needs no archive, and
//! from their inputs' index sets alone, so it needs no chunk data. A
//! reorganization drops the abandoned blocks from the window.

use std::collections::HashSet;
use std::collections::VecDeque;
use std::sync::Arc;

use neptune_consensus::block::Block;
use neptune_mutator_set::mutator_set_accumulator::MutatorSetAccumulator;
use neptune_mutator_set::removal_record::RemovalRecord;
use neptune_mutator_set::removal_record::absolute_index_set::AbsoluteIndexSet;
use serde::Deserialize;
use serde::Serialize;
use tasm_lib::prelude::Digest;

/// How many blocks behind the tip a transaction's mutator set may be for the
/// transaction to be judged against it. Policy, not consensus.
pub const MAX_TX_SYNC_DEPTH: usize = 3;

/// How many of the tip's ancestors the window holds at most, and thereby the
/// number of blocks in the deepest reorganization it can undo.
///
/// Each ancestor takes up around 50 kB, and rarely more than 100 kB.
pub const MAX_NUM_ANCESTORS: usize = 10;

const _: () = assert!(MAX_TX_SYNC_DEPTH <= MAX_NUM_ANCESTORS);

/// The index sets a block removed and the mutator set that resulted.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Entry {
    block_hash: Digest,
    mutator_set_hash: Digest,
    mutator_set_after: MutatorSetAccumulator,

    /// `None` for the oldest entry.
    removed: Option<Vec<AbsoluteIndexSet>>,
}

/// The mutator set at the tip and at up to [`MAX_NUM_ANCESTORS`] of its
/// nearest ancestors, with the index sets removed between them.
///
/// Cheap to clone: entries are shared, so a caller can take a snapshot and
/// release the chain-state lock before verifying a proof.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecentMutatorSets {
    /// Oldest first, tip last. Never empty.
    entries: VecDeque<Arc<Entry>>,
}

/// Why removal records do not hold at the tip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatchUpError {
    /// Neither the tip's mutator set nor a held ancestor's.
    UnknownMutatorSet,

    /// The input at this index was spent by a block since.
    SpentSince(usize),
}

impl RecentMutatorSets {
    /// A window holding only the given tip.
    ///
    /// # Panics
    ///
    /// Panics if the block has no mutator set after.
    pub fn new(tip: &Block) -> Self {
        let entry = Self::entry_for(tip);
        Self {
            entries: VecDeque::from([Arc::new(entry)]),
        }
    }

    fn entry_for(block: &Block) -> Entry {
        let mutator_set_after = block
            .mutator_set_accumulator_after()
            .expect("Block held as tip must have mutator set after");
        Entry {
            block_hash: block.hash(),
            mutator_set_hash: mutator_set_after.hash(),
            mutator_set_after,
            removed: Some(block.kernel.removal_index_sets()),
        }
    }

    /// Record a new tip. Blocks that are reorganized away are dropped. If no
    /// parents of the new tip are known, only the known tip is stored.
    ///
    /// # Panics
    ///
    /// Panics if the block has no mutator set after.
    pub fn update(&mut self, new_tip: &Block) {
        let entry = Self::entry_for(new_tip);
        let parent = new_tip.header().prev_block_digest;
        let num_kept = self
            .entries
            .iter()
            .position(|entry| entry.block_hash == parent)
            .map_or(0, |position| position + 1);
        self.entries.truncate(num_kept);
        self.push(entry);
    }

    fn push(&mut self, entry: Entry) {
        self.entries.push_back(Arc::new(entry));
        while self.entries.len() > MAX_NUM_ANCESTORS + 1 {
            self.entries.pop_front();
        }

        // Records are only ever brought forward across the entries after the
        // oldest, so its removals are dead weight.
        let oldest = self
            .entries
            .front_mut()
            .expect("Window always holds at least the tip");
        if oldest.removed.is_some() {
            *oldest = Arc::new(Entry {
                block_hash: oldest.block_hash,
                mutator_set_hash: oldest.mutator_set_hash,
                mutator_set_after: oldest.mutator_set_after.clone(),
                removed: None,
            });
        }
    }

    fn tip_entry(&self) -> &Entry {
        self.entries
            .back()
            .expect("Window must hold at least the tip")
    }

    /// Whether the block with the given hash is the last one in the window.
    pub fn ends_with(&self, block_hash: Digest) -> bool {
        self.entries
            .back()
            .is_some_and(|tip| tip.block_hash == block_hash)
    }

    pub fn tip_block_hash(&self) -> Digest {
        self.tip_entry().block_hash
    }

    pub fn tip_mutator_set(&self) -> &MutatorSetAccumulator {
        &self.tip_entry().mutator_set_after
    }

    pub fn tip_mutator_set_hash(&self) -> Digest {
        self.tip_entry().mutator_set_hash
    }

    /// Not counting the tip.
    pub fn num_ancestors(&self) -> usize {
        self.entries.len() - 1
    }

    /// Oldest first.
    fn position(&self, mutator_set_hash: Digest) -> Option<usize> {
        self.entries
            .iter()
            .position(|entry| entry.mutator_set_hash == mutator_set_hash)
    }

    /// Blocks behind the tip. Zero for the tip itself.
    pub fn depth_of(&self, mutator_set_hash: Digest) -> Option<usize> {
        self.position(mutator_set_hash)
            .map(|position| self.entries.len() - 1 - position)
    }

    /// Whether a transaction built against the mutator set with the given hash
    /// is at most [`MAX_TX_SYNC_DEPTH`] blocks behind the tip.
    pub fn is_recent_enough_for_tx(&self, mutator_set_hash: Digest) -> bool {
        self.depth_of(mutator_set_hash)
            .is_some_and(|depth| depth <= MAX_TX_SYNC_DEPTH)
    }

    /// The hashes of the blocks stored here, the tip's first.
    pub fn block_hashes(&self) -> Vec<Digest> {
        self.entries
            .iter()
            .rev()
            .map(|entry| entry.block_hash)
            .collect()
    }

    pub fn contains_block(&self, block_hash: Digest) -> bool {
        self.entries
            .iter()
            .any(|entry| entry.block_hash == block_hash)
    }

    pub fn mutator_set(&self, mutator_set_hash: Digest) -> Option<&MutatorSetAccumulator> {
        self.position(mutator_set_hash)
            .map(|position| &self.entries[position].mutator_set_after)
    }

    /// Return the mutator set after the specified block.
    pub fn mutator_set_by_block_digest(&self, block_hash: Digest) -> Option<MutatorSetAccumulator> {
        let position = self
            .entries
            .iter()
            .position(|entry| entry.block_hash == block_hash)?;

        Some(self.entries[position].mutator_set_after.to_owned())
    }

    /// Return the list of absolute index sets and the number of addition
    /// records added by all blocks since the requested one, latest block is
    /// returned as the 1st element. Empty list for the current tip.
    ///
    /// In other words: returns the mutator set difference generated by each
    /// block since the one in question. Always Some(vec![]) for the tip, and
    /// None for a block not known to this data structure.
    pub fn changes_after(&self, block_hash: Digest) -> Option<Vec<(Vec<AbsoluteIndexSet>, u64)>> {
        use tasm_lib::twenty_first::util_types::mmr::mmr_trait::Mmr;

        let position = self
            .entries
            .iter()
            .position(|entry| entry.block_hash == block_hash)?;
        let parents = self.entries.iter().skip(position);
        let blocks = self.entries.iter().skip(position + 1);
        let changes = parents.zip(blocks).rev().map(|(parent, block)| {
            let removed = block.removed.clone().expect("Only the oldest lacks these");
            let num_leafs_before = parent.mutator_set_after.aocl.num_leafs();
            let num_added = block.mutator_set_after.aocl.num_leafs() - num_leafs_before;
            (removed, num_added)
        });

        Some(changes.collect())
    }

    /// Bring removal records forward from the mutator set with the given
    /// hash to the tip. The caller must have validated them against the
    /// former. The returned records validate against the tip and are all
    /// removable there.
    pub fn catch_up(
        &self,
        mutator_set_hash: Digest,
        removal_records: &[RemovalRecord],
    ) -> Result<(), CatchUpError> {
        let Some(position) = self.position(mutator_set_hash) else {
            return Err(CatchUpError::UnknownMutatorSet);
        };
        let ancestor = &self.entries[position].mutator_set_after;
        let spent_since: HashSet<u128> = self
            .entries
            .iter()
            .skip(position + 1)
            .flat_map(|entry| entry.removed.iter().flatten())
            .flat_map(|index_set| index_set.iter())
            .collect();
        let spent = removal_records.iter().position(|removal_record| {
            removal_record.absolute_indices.iter().all(|index| {
                spent_since.contains(&index) || ancestor.index_is_set(removal_record, index)
            })
        });
        match spent {
            Some(index) => Err(CatchUpError::SpentSince(index)),
            None => Ok(()),
        }
    }
}

#[cfg(any(test, feature = "test-helpers"))]
use neptune_consensus::block::mutator_set_update::MutatorSetUpdate;
#[cfg(any(test, feature = "test-helpers"))]
use tasm_lib::prelude::Tip5;

#[cfg(any(test, feature = "test-helpers"))]
impl RecentMutatorSets {
    /// A window holding only the given mutator set, for tests without blocks.
    pub fn for_mutator_set(mutator_set_after: MutatorSetAccumulator) -> Self {
        let entry = Entry {
            block_hash: Digest::default(),
            mutator_set_hash: mutator_set_after.hash(),
            mutator_set_after,
            removed: None,
        };
        Self {
            entries: VecDeque::from([Arc::new(entry)]),
        }
    }

    /// Extend the window by one block applying `update`, without a [`Block`].
    pub fn push_update(&mut self, update: MutatorSetUpdate) {
        let mut mutator_set_after = self.tip_mutator_set().clone();
        update
            .apply_to_accumulator(&mut mutator_set_after)
            .expect("Test update must apply to tip mutator set");
        let removed = update
            .removals
            .iter()
            .map(|removal_record| removal_record.absolute_indices)
            .collect();
        let entry = Entry {
            block_hash: Tip5::hash_pair(self.tip_block_hash(), mutator_set_after.hash()),
            mutator_set_hash: mutator_set_after.hash(),
            mutator_set_after,
            removed: Some(removed),
        };
        self.push(entry);
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use neptune_consensus::block::test_helpers::invalid_empty_block;
    use neptune_consensus::block::test_helpers::invalid_empty_block_with_num_outputs;
    use neptune_mutator_set::addition_record::AdditionRecord;
    use neptune_mutator_set::msa_and_records::MsaAndRecords;
    use neptune_primitives::network::Network;
    use proptest::arbitrary::Arbitrary;
    use proptest::strategy::Strategy;
    use proptest::strategy::ValueTree;
    use proptest::test_runner::TestRunner;

    use super::*;

    fn chain(network: Network, length: usize) -> Vec<Block> {
        let mut blocks = vec![Block::genesis(network)];
        for _ in 0..length {
            let next = invalid_empty_block_with_num_outputs(blocks.last().unwrap(), network, 3);
            blocks.push(next);
        }
        blocks
    }

    #[test]
    fn new_window_holds_only_the_tip() {
        let network = Network::Main;
        let genesis = Block::genesis(network);
        let window = RecentMutatorSets::new(&genesis);
        let genesis_msh = genesis.mutator_set_accumulator_after().unwrap().hash();

        assert_eq!(0, window.num_ancestors());
        assert_eq!(genesis.hash(), window.tip_block_hash());
        assert_eq!(genesis_msh, window.tip_mutator_set_hash());
        assert_eq!(Some(0), window.depth_of(genesis_msh));
        assert!(window.is_recent_enough_for_tx(genesis_msh));
        assert!(!window.is_recent_enough_for_tx(Digest::default()));
        assert!(window.ends_with(genesis.hash()));
        assert!(!window.ends_with(Digest::default()));
        assert_eq!(None, window.depth_of(Digest::default()));
    }

    #[test]
    fn window_keeps_at_most_max_depth_ancestors() {
        let network = Network::Main;
        let blocks = chain(network, MAX_NUM_ANCESTORS + 3);
        let mut window = RecentMutatorSets::new(&blocks[0]);
        let msh = |block: &Block| block.mutator_set_accumulator_after().unwrap().hash();

        for (i, block) in blocks.iter().enumerate().skip(1) {
            window.update(block);
            assert_eq!(block.hash(), window.tip_block_hash());
            assert_eq!(msh(block), window.tip_mutator_set_hash());
            assert_eq!(i.min(MAX_NUM_ANCESTORS), window.num_ancestors());
        }

        // The last MAX_NUM_ANCESTORS + 1 blocks are held, at the right depths.
        let tip_index = blocks.len() - 1;
        for (i, block) in blocks.iter().enumerate() {
            let expected = (tip_index - i <= MAX_NUM_ANCESTORS).then_some(tip_index - i);
            assert_eq!(expected, window.depth_of(msh(block)), "block {i}");
            assert_eq!(
                tip_index - i <= MAX_TX_SYNC_DEPTH,
                window.is_recent_enough_for_tx(msh(block))
            );
            assert_eq!(expected.is_some(), window.contains_block(block.hash()));
            assert_eq!(expected.is_some(), window.mutator_set(msh(block)).is_some());
            assert_eq!(
                expected.is_some(),
                window.mutator_set_by_block_digest(block.hash()).is_some()
            );
        }
    }

    #[test]
    fn reorganization_keeps_the_blocks_up_to_the_new_tips_parent() {
        let network = Network::Main;
        let blocks = chain(network, MAX_NUM_ANCESTORS);
        let msh = |block: &Block| block.mutator_set_accumulator_after().unwrap().hash();

        // A child of every held block. All but the last abandon blocks.
        for (i, parent) in blocks.iter().enumerate() {
            let mut window = RecentMutatorSets::new(&blocks[0]);
            for block in &blocks[1..] {
                window.update(block);
            }
            let fork = invalid_empty_block(parent, network);
            window.update(&fork);

            assert_eq!(fork.hash(), window.tip_block_hash());
            assert_eq!(
                std::cmp::min(i + 1, MAX_NUM_ANCESTORS),
                window.num_ancestors()
            );
            for (j, block) in blocks.iter().enumerate() {
                let depth = (j <= i).then(|| i + 1 - j);
                let expected = depth.filter(|depth| *depth <= MAX_NUM_ANCESTORS);
                assert_eq!(
                    expected,
                    window.depth_of(msh(block)),
                    "fork on {i}, block {j}"
                );
            }
            assert_eq!(Some(vec![]), window.changes_after(fork.hash()));
            assert_eq!(1, window.changes_after(parent.hash()).unwrap().len());
        }
    }

    #[test]
    fn tip_on_a_parent_not_held_reduces_the_window_to_the_new_tip() {
        let network = Network::Main;
        let blocks = chain(network, MAX_NUM_ANCESTORS + 2);
        let mut window = RecentMutatorSets::new(&blocks[0]);
        for block in &blocks[1..] {
            window.update(block);
        }

        // Block 0 has left the window.
        let fork = invalid_empty_block(&blocks[0], network);
        window.update(&fork);

        assert_eq!(0, window.num_ancestors());
        assert_eq!(fork.hash(), window.tip_block_hash());
        assert!(!window.contains_block(blocks.last().unwrap().hash()));
    }

    #[test]
    fn encoded_window_holds_the_same_after_decoding() {
        let network = Network::Main;
        let blocks = chain(network, MAX_NUM_ANCESTORS);
        let mut window = RecentMutatorSets::new(&blocks[0]);
        for block in &blocks[1..] {
            window.update(block);
        }

        let encoded = bincode::serialize(&window).unwrap();
        let decoded: RecentMutatorSets = bincode::deserialize(&encoded).unwrap();
        assert_eq!(window.num_ancestors(), decoded.num_ancestors());
        for block in &blocks {
            let hash = block.hash();
            assert_eq!(window.ends_with(hash), decoded.ends_with(hash));
            assert_eq!(window.changes_after(hash), decoded.changes_after(hash));
            assert_eq!(
                window.mutator_set_by_block_digest(hash),
                decoded.mutator_set_by_block_digest(hash)
            );
        }
    }

    #[test]
    fn decoded_window_without_entries_does_not_end_with_any_block() {
        let no_entries: VecDeque<Arc<Entry>> = VecDeque::new();
        let encoded = bincode::serialize(&no_entries).unwrap();
        let decoded: RecentMutatorSets = bincode::deserialize(&encoded).unwrap();
        assert!(!decoded.ends_with(Digest::default()));
    }

    #[test]
    fn duplicate_tip_update_does_not_grow_the_window() {
        let network = Network::Main;
        let blocks = chain(network, 2);
        let mut window = RecentMutatorSets::new(&blocks[0]);
        window.update(&blocks[1]);
        window.update(&blocks[2]);
        window.update(&blocks[2]);
        assert_eq!(2.min(MAX_NUM_ANCESTORS), window.num_ancestors());
        assert_eq!(blocks[2].hash(), window.tip_block_hash());
    }

    /// A mutator set with removal records valid against it.
    fn msa_with_records(num_records: usize) -> MsaAndRecords {
        let removables =
            vec![(Digest::default(), Digest::default(), Digest::default()); num_records];
        let mut test_runner = TestRunner::deterministic();
        MsaAndRecords::arbitrary_with((removables, 1u64 << 20))
            .new_tree(&mut test_runner)
            .unwrap()
            .current()
    }

    #[test]
    fn catch_up_through_additions_only() {
        let msa_and_records = msa_with_records(2);
        let old_msh = msa_and_records.mutator_set_accumulator.hash();
        let records = msa_and_records.unpacked_removal_records();
        let mut window =
            RecentMutatorSets::for_mutator_set(msa_and_records.mutator_set_accumulator);

        // Enough additions to slide the window a few times.
        let additions = (0..40u64)
            .map(|i| AdditionRecord::new(Digest::new([i.into(); 5])))
            .collect::<Vec<_>>();
        window.push_update(MutatorSetUpdate::new(vec![], additions));
        assert_eq!(1, window.num_ancestors());
        assert_ne!(old_msh, window.tip_mutator_set_hash());

        assert_eq!(Ok(()), window.catch_up(old_msh, &records));
    }

    #[test]
    fn catch_up_reports_input_spent_since() {
        let msa_and_records = msa_with_records(3);
        let old_msh = msa_and_records.mutator_set_accumulator.hash();
        let records = msa_and_records.unpacked_removal_records();
        let mut window =
            RecentMutatorSets::for_mutator_set(msa_and_records.mutator_set_accumulator);

        // A block spends the second record.
        window.push_update(MutatorSetUpdate::new(vec![records[1].clone()], vec![]));

        assert_eq!(
            Err(CatchUpError::SpentSince(1)),
            window.catch_up(old_msh, &records)
        );

        // The other two, on their own, come through fine.
        let others = [records[0].clone(), records[2].clone()];
        assert_eq!(Ok(()), window.catch_up(old_msh, &others));
    }

    #[test]
    fn catch_up_at_tip_holds() {
        let msa_and_records = msa_with_records(2);
        let msh = msa_and_records.mutator_set_accumulator.hash();
        let records = msa_and_records.unpacked_removal_records();
        let window = RecentMutatorSets::for_mutator_set(msa_and_records.mutator_set_accumulator);

        assert_eq!(Ok(()), window.catch_up(msh, &records));
    }

    #[test]
    fn catch_up_rejects_unknown_mutator_set() {
        let msa_and_records = msa_with_records(1);
        let records = msa_and_records.unpacked_removal_records();
        let window = RecentMutatorSets::for_mutator_set(msa_and_records.mutator_set_accumulator);

        assert_eq!(
            Err(CatchUpError::UnknownMutatorSet),
            window.catch_up(Digest::default(), &records)
        );
    }

    #[test]
    fn catch_up_across_the_whole_window() {
        let msa_and_records = msa_with_records(4);
        let old_msh = msa_and_records.mutator_set_accumulator.hash();
        let records = msa_and_records.unpacked_removal_records();
        let mut window =
            RecentMutatorSets::for_mutator_set(msa_and_records.mutator_set_accumulator);

        // Additions in every block. The last block also spends the last record.
        let additions = |seed: u64, n: u64| {
            (0..n)
                .map(|i| AdditionRecord::new(Digest::new([(seed * 1000 + i).into(); 5])))
                .collect::<Vec<_>>()
        };
        let depth = MAX_NUM_ANCESTORS as u64;
        // The spent record must be synced to the state it is applied to.
        let mut spent = records[3].clone();
        let mut synced_to = window.tip_mutator_set().clone();
        for seed in 1..depth {
            let update = MutatorSetUpdate::new(vec![], additions(seed, 9));
            update
                .apply_to_accumulator_and_records(&mut synced_to, &mut [&mut spent], &mut [])
                .unwrap();
            window.push_update(update);
        }
        window.push_update(MutatorSetUpdate::new(vec![spent], additions(depth, 17)));
        assert_eq!(Some(MAX_NUM_ANCESTORS), window.depth_of(old_msh));

        assert_eq!(
            Err(CatchUpError::SpentSince(3)),
            window.catch_up(old_msh, &records)
        );

        assert_eq!(Ok(()), window.catch_up(old_msh, &records[..3]));
    }
}
