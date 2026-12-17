use anyhow::Result;
use anyhow::ensure;
use neptune_consensus::block::Block;
use neptune_consensus::block::BlockProof;
use neptune_consensus::block::block_appendix::BlockAppendix;
use neptune_consensus::block::block_body::BlockBody;
use neptune_consensus::block::block_header::BlockHeader;
use serde::Deserialize;
use serde::Serialize;
use tasm_lib::prelude::Digest;

use super::transfer_block::block_from_transfer;

/// Data structure for communicating blocks without their proofs. The hash of
/// the block is not communicated such that the receiver is forced to calculate
/// it themselves.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Eq)]
pub struct TransferBlockKernel {
    pub header: BlockHeader,
    pub body: BlockBody,
    pub appendix: BlockAppendix,
    pub proof_hash: Digest,
}

impl TryFrom<TransferBlockKernel> for Block {
    type Error = anyhow::Error;

    fn try_from(transfer: TransferBlockKernel) -> Result<Self> {
        block_from_transfer(
            transfer.header,
            transfer.body,
            transfer.appendix,
            BlockProof::OnlyHash(transfer.proof_hash),
        )
    }
}

impl TryFrom<Block> for TransferBlockKernel {
    type Error = anyhow::Error;

    fn try_from(block: Block) -> Result<Self> {
        ensure!(
            !block.header().height.is_genesis(),
            "The genesis block cannot be transferred"
        );

        Ok(Self {
            header: *block.header(),
            body: block.body().clone(),
            appendix: block.appendix().clone(),
            proof_hash: block.proof.hash(),
        })
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use neptune_consensus::block::test_helpers::invalid_empty_block_with_proof_size;
    use neptune_primitives::network::Network;
    use tasm_lib::twenty_first::util_types::mmr::mmr_accumulator::MmrAccumulator;

    use super::*;

    #[test]
    fn transferred_block_has_the_same_hash_but_no_proof() {
        let network = Network::Main;
        let genesis = Block::genesis(network);
        for proof_size in [0, 5, 100] {
            let block = invalid_empty_block_with_proof_size(&genesis, network, proof_size);
            let transfer = TransferBlockKernel::try_from(block.clone()).unwrap();
            let received = Block::try_from(transfer.clone()).unwrap();
            assert_eq!(block.hash(), received.hash());
            assert_eq!(block.kernel, received.kernel);
            assert!(!received.has_proof());

            // A node without the proof transfers the same.
            assert_eq!(transfer, received.try_into().unwrap());
        }
    }

    #[test]
    fn genesis_block_cannot_be_transferred() {
        let network = Network::Main;
        let genesis = Block::genesis(network);
        assert!(TransferBlockKernel::try_from(genesis.clone()).is_err());

        let block = invalid_empty_block_with_proof_size(&genesis, network, 0);
        let mut transfer = TransferBlockKernel::try_from(block).unwrap();
        transfer.header = *genesis.header();
        assert!(Block::try_from(transfer).is_err());
    }

    #[test]
    fn malformed_block_mmr_is_refused() {
        let network = Network::Main;
        let block = invalid_empty_block_with_proof_size(&Block::genesis(network), network, 0);
        let mut transfer = TransferBlockKernel::try_from(block).unwrap();
        transfer.body.block_mmr_accumulator = MmrAccumulator::init(vec![], 1);
        assert!(Block::try_from(transfer).is_err());
    }
}
