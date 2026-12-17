use anyhow::Result;
use anyhow::bail;
use anyhow::ensure;
use neptune_consensus::block::Block;
use neptune_consensus::block::BlockProof;
use neptune_consensus::block::block_appendix::BlockAppendix;
use neptune_consensus::block::block_body::BlockBody;
use neptune_consensus::block::block_header::BlockHeader;
use neptune_consensus::transaction::validity::neptune_proof::Proof;
use neptune_primitives::block_height::BlockHeight;
use serde::Deserialize;
use serde::Serialize;
use tasm_lib::twenty_first::util_types::mmr::mmr_trait::Mmr;

/// Data structure for communicating blocks with peers. The hash digest is not
/// communicated such that the receiver is forced to calculate it themselves.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Eq)]
pub struct TransferBlock {
    pub header: BlockHeader,
    pub body: BlockBody,
    pub appendix: BlockAppendix,
    pub proof: Proof,
}

impl TryFrom<TransferBlock> for Block {
    type Error = anyhow::Error;

    fn try_from(t_block: TransferBlock) -> std::result::Result<Self, Self::Error> {
        block_from_transfer(
            t_block.header,
            t_block.body,
            t_block.appendix,
            BlockProof::SingleProof(t_block.proof),
        )
    }
}

/// Assemble a block received from a peer. An error if it is the genesis block
/// or if any of its MMR accumulators is malformed.
pub(super) fn block_from_transfer(
    header: BlockHeader,
    body: BlockBody,
    appendix: BlockAppendix,
    proof: BlockProof,
) -> Result<Block> {
    ensure!(
        header.height != BlockHeight::genesis(),
        "The genesis block cannot be transferred or decoded from transfer",
    );

    let mutator_set = body.mutator_set_accumulator();
    for mmr in [
        &body.block_mmr_accumulator,
        &mutator_set.aocl,
        &mutator_set.swbf_inactive,
    ] {
        ensure!(
            mmr.peaks().len() == mmr.num_leafs().count_ones() as usize,
            "The number of peaks of an MMR accumulator must match its leaf count",
        );
    }

    Ok(Block::new(header, body, appendix, proof))
}

impl TryFrom<Block> for TransferBlock {
    type Error = anyhow::Error;

    fn try_from(value: Block) -> Result<Self> {
        (&value).try_into()
    }
}

impl TryFrom<&Block> for TransferBlock {
    type Error = anyhow::Error;

    fn try_from(block: &Block) -> Result<Self> {
        let proof = match &block.proof {
            BlockProof::SingleProof(sp) => sp.clone(),
            BlockProof::Genesis => {
                bail!("The Genesis block cannot be transferred")
            }
            BlockProof::Invalid => {
                bail!("Invalid blocks cannot be transferred");
            }
            BlockProof::OnlyHash(_) => {
                bail!("Blocks without their proof cannot be transferred");
            }
        };
        Ok(Self {
            header: block.kernel.header,
            body: block.kernel.body.clone(),
            proof,
            appendix: block.kernel.appendix().clone(),
        })
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use neptune_consensus::block::test_helpers::invalid_empty_block;
    use neptune_primitives::network::Network;
    use tasm_lib::twenty_first::util_types::mmr::mmr_accumulator::MmrAccumulator;

    use super::*;

    #[test]
    fn transfer_block_with_peak_count_not_matching_leaf_count_is_refused() {
        let network = Network::Main;
        let mut block = invalid_empty_block(&Block::genesis(network), network);
        block.set_proof(BlockProof::SingleProof(Proof::invalid()));
        let transfer_block = TransferBlock::try_from(block).unwrap();
        assert!(Block::try_from(transfer_block.clone()).is_ok());

        let one_leaf_no_peaks = MmrAccumulator::init(vec![], 1);

        let mut bad_block_mmr = transfer_block.clone();
        bad_block_mmr.body.block_mmr_accumulator = one_leaf_no_peaks.clone();
        assert!(Block::try_from(bad_block_mmr).is_err());

        let mut bad_aocl = transfer_block.clone();
        bad_aocl.body.mutator_set_accumulator_mut().aocl = one_leaf_no_peaks.clone();
        assert!(Block::try_from(bad_aocl).is_err());

        let mut bad_swbf_inactive = transfer_block;
        bad_swbf_inactive
            .body
            .mutator_set_accumulator_mut()
            .swbf_inactive = one_leaf_no_peaks;
        assert!(Block::try_from(bad_swbf_inactive).is_err());
    }

    #[test]
    fn block_without_its_proof_cannot_be_transferred() {
        let network = Network::Main;
        let mut block = invalid_empty_block(&Block::genesis(network), network);
        block.set_proof(BlockProof::OnlyHash(block.proof.hash()));
        assert!(TransferBlock::try_from(block).is_err());
    }

    #[test]
    fn transfer_block_with_any_lock_free_mmr_is_accepted() {
        let network = Network::Main;
        let mut block = invalid_empty_block(&Block::genesis(network), network);
        block.set_proof(BlockProof::SingleProof(Proof::invalid()));
        let mut transfer_block = TransferBlock::try_from(block).unwrap();
        transfer_block.body.lock_free_mmr_accumulator = MmrAccumulator::init(vec![], 1);

        assert!(Block::try_from(transfer_block).is_ok());
    }

    #[test]
    fn cannot_transfer_blocks_that_are_not_single_proof_supported() {
        let network = Network::Main;
        let genesis = Block::genesis(network);
        let tblock_genesis: Result<TransferBlock> = (&genesis).try_into();
        assert!(
            tblock_genesis.is_err(),
            "Transferring genesis block is disallowed"
        );
        let invalid_block_1 = invalid_empty_block(&genesis, network);
        let tblock_1 = TransferBlock::try_from(invalid_block_1);
        assert!(
            tblock_1.is_err(),
            "Transferring invalid block is disallowed"
        );
    }
}
