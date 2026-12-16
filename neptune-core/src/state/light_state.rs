use std::path::Path;

use anyhow::Result;
use neptune_consensus::block::Block;
use neptune_mempool::recent_mutator_sets::RecentMutatorSets;
use neptune_mutator_set::mutator_set_accumulator::MutatorSetAccumulator;
use neptune_primitives::network::Network;
use neptune_primitives::timestamp::Timestamp;
use tracing::warn;

/// LightState represents the latest accepted block,
/// along with bookkeeping information about it
#[derive(Debug, Clone)]
pub struct LightState {
    /// A valid block that has the most accumulated proof-of-work of all blocks
    /// seen on the network.
    ///
    /// Usually just refers to the block with the highest block height, and the
    /// most-recently mined block. Often referred to as "the most canonical
    /// block".
    tip: Block,

    /// The timestamp difference between the tip and its immediate predecessor.
    ///
    /// Will only be set if the previous tip was the immediate predecessor of
    /// the current. In normal operations, this will be the time it took miners
    /// to find the current tip.
    time_to_mine: Option<Timestamp>,

    /// The network that the light state belongs to.
    ///
    /// Matches the network on which the node was started.
    network: Network,

    /// The mutator set after the tip, and after its nearest ancestors.
    recent_mutator_sets: RecentMutatorSets,
}

impl LightState {
    /// Contruct a new light state, from a block.
    pub fn new(block: Block, network: Network) -> Self {
        Self {
            recent_mutator_sets: RecentMutatorSets::new(&block),
            tip: block,
            time_to_mine: None,
            network,
        }
    }

    pub(super) fn recent_mutator_sets(&self) -> &RecentMutatorSets {
        &self.recent_mutator_sets
    }

    /// Write the recent mutator sets to the file, in place of its content.
    pub(super) async fn store_recent_mutator_sets(&self, path: &Path) -> Result<()> {
        let encoded = bincode::serialize(&self.recent_mutator_sets)?;
        tokio::fs::write(path, encoded).await?;

        Ok(())
    }

    /// Read the recent mutator sets from the file, if it holds those that end
    /// with the tip. Otherwise change nothing.
    pub(super) async fn restore_recent_mutator_sets(&mut self, path: &Path) {
        let Ok(encoded) = tokio::fs::read(path).await else {
            return;
        };
        match bincode::deserialize::<RecentMutatorSets>(&encoded) {
            Ok(stored) if stored.ends_with(self.tip.hash()) => self.recent_mutator_sets = stored,
            Ok(_) => (),
            Err(error) => warn!("Stored recent mutator sets do not decode: {error}"),
        }
    }

    /// A reference to the most canonical block seen on the network.
    pub fn tip(&self) -> &Block {
        &self.tip
    }

    /// Return the network on which this node runs.
    pub(super) fn network(&self) -> Network {
        self.network
    }

    /// Return the mutator set accumulator as it looks after the application of
    /// this block, after having added the guesser rewards.
    pub(super) fn tip_mutator_set_after(&self) -> MutatorSetAccumulator {
        self.recent_mutator_sets.tip_mutator_set().clone()
    }

    /// The time it took miners to mine the current tip.
    pub fn time_to_mine(&self) -> Option<Timestamp> {
        self.time_to_mine
    }

    /// update the light state with a new block, which becomes the new tip.
    pub fn update(&mut self, new_block: Block) {
        let time_to_mine = if new_block.header().prev_block_digest == self.tip.hash() {
            // Only set if new tip is direct descendant of previous tip
            Some(new_block.header().timestamp - self.tip.header().timestamp)
        } else {
            None
        };

        self.recent_mutator_sets.update(&new_block);

        self.tip = new_block;
        self.time_to_mine = time_to_mine;
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub(crate) mod tests {
    use neptune_consensus::block::block_appendix::BlockAppendix;
    use neptune_consensus::block::block_header::BlockHeader;
    use neptune_consensus::block::Block;
    use neptune_consensus::block::BlockProof;
    use neptune_primitives::network::Network;
    use rand::rngs::StdRng;
    use rand::RngExt;
    use rand::SeedableRng;

    use super::*;

    impl LightState {
        pub(crate) fn tip_mut(&mut self) -> &mut Block {
            &mut self.tip
        }
    }

    #[test]
    fn update_works() {
        let network = Network::Main;
        let previous_block = Block::genesis(network);
        let previous_block_hash = previous_block.hash();
        let new_timestamp = previous_block.header().timestamp + Timestamp::hours(1);
        let mut light_state = LightState::new(previous_block.clone(), network);
        assert_eq!(light_state.tip().hash(), previous_block_hash);

        let new_block: Block = Block::new(
            BlockHeader::template_header(
                previous_block.clone().header(),
                previous_block_hash,
                new_timestamp,
                Timestamp::minutes(10),
                network,
            ),
            previous_block.body().clone(),
            BlockAppendix::default(),
            BlockProof::default(),
        );

        light_state.update(new_block);
        assert_eq!(light_state.time_to_mine(), Some(Timestamp::hours(1)));
        assert_eq!(light_state.tip().header().timestamp, new_timestamp);
    }

    #[test]
    fn time_to_mine_should_be_missing_until_updated() {
        let network = Network::Main;
        let previous_block = Block::genesis(network);
        let light_state = LightState::new(previous_block.clone(), network);
        assert_eq!(light_state.time_to_mine(), None);
    }

    #[test]
    fn time_to_mine_should_be_missing_if_tip_not_direct_descendant() {
        let network = Network::Main;
        let mut rng: StdRng = SeedableRng::seed_from_u64(893423984254);
        let previous_block = Block::genesis(network);
        let previous_block_hash = previous_block.hash();
        let new_timestamp = previous_block.header().timestamp + Timestamp::hours(1);
        let mut light_state = LightState::new(previous_block, network);
        assert_eq!(light_state.tip().hash(), previous_block_hash);

        let mut new_block: Block = rng.random();

        new_block.set_difficulty_related_fields(new_timestamp, new_block.header().difficulty, None);

        light_state.update(new_block);
        assert_eq!(light_state.time_to_mine(), None);
    }
}
