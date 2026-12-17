use neptune_consensus::block::block_validation_error::BlockValidationError;
use neptune_consensus::block::Block;
use neptune_primitives::network::Network;
use neptune_primitives::timestamp::Timestamp;

/// An abstract function to decide if one block is valid given its predecessor.
///
/// This function is used by the sync loop when supplying tip-successor blocks
/// to the main loop: those tip-successors must be validated first.
///
/// The key word in the first sentence is abstract: using this formalism instead
/// of [`Block::is_valid`] allows the code to make abstraction of the concrete
/// validity function and, consequently, allows the caller to inject the correct
/// one. In production, there is only one variant, `Production`, which points to
/// [`Block::is_valid`]. However, for testing you might want to bypass that
/// step.
///
/// In practice, this data structure is used on the level of module `sync_loop`
/// and is not exposed through any outward-facing APIs or function signatures.
/// Indeed, the outward-facing API is given by `SyncLoopHandle` and to create it
/// the caller needs to pass a `Network` object instead. The correct
/// `BlockValidator` is inferred from this object.
#[derive(Debug, Clone)]
pub(crate) enum BlockValidator {
    Production {
        network: Network,
    },
    #[cfg(test)]
    Test,
    /// Rejects every block; for testing how the sync loop handles a
    /// tip-successor that fails validation.
    #[cfg(test)]
    TestReject,
    /// Rejects one specific block; for testing how the sync loop handles a
    /// height slot poisoned with a block that does not belong to the chain
    /// being synced.
    #[cfg(test)]
    TestRejectDigest(tasm_lib::prelude::Digest),
    /// Panics on the first verification and accepts every later one; for
    /// testing that the sync loop survives a panicking subtask.
    #[cfg(test)]
    TestPanicOnce(std::sync::Arc<std::sync::atomic::AtomicBool>),
}

impl BlockValidator {
    pub(super) fn new(network: Network) -> Self {
        #[cfg(test)]
        match network {
            Network::Main => Self::Production { network },
            _ => Self::Test,
        }

        #[cfg(not(test))]
        Self::Production { network }
    }

    /// Use the abstract block validator to check block validity. A block whose
    /// proof is missing is valid if it is valid in all other respects. The
    /// caller must ensure that such a block is an ancestor of a valid block.
    pub(crate) async fn verify(&self, successor: &Block, predecessor: &Block) -> bool {
        match self {
            BlockValidator::Production { network } => {
                let timestamp = Timestamp::now();
                let validity = successor.validate(predecessor, timestamp, *network).await;

                // The proof is checked last, so nothing else is wrong.
                let only_lacks_proof =
                    !successor.has_proof() && validity == Err(BlockValidationError::ProofQuality);

                only_lacks_proof || validity.is_ok()
            }

            #[cfg(test)]
            BlockValidator::Test => true,

            #[cfg(test)]
            BlockValidator::TestReject => false,

            #[cfg(test)]
            BlockValidator::TestRejectDigest(digest) => successor.hash() != *digest,

            #[cfg(test)]
            BlockValidator::TestPanicOnce(has_panicked) => {
                assert!(
                    has_panicked.swap(true, std::sync::atomic::Ordering::SeqCst),
                    "test validator panics on its first call"
                );
                true
            }
        }
    }

    /// Use the abstract block validator to check that the block has a valid PoW
    /// hash.
    pub(crate) fn check_pow(&self, successor: &Block, predecessor: &Block) -> bool {
        match self {
            BlockValidator::Production { network } => {
                successor.has_proof_of_work(*network, predecessor.header())
            }

            #[cfg(test)]
            BlockValidator::Test
            | BlockValidator::TestReject
            | BlockValidator::TestRejectDigest(_)
            | BlockValidator::TestPanicOnce(_) => true,
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use macro_rules_attr::apply;
    use neptune_consensus::block::block_appendix::BlockAppendix;
    use neptune_consensus::block::BlockProof;
    use rand::rngs::StdRng;
    use rand::RngExt;
    use rand::SeedableRng;

    use super::*;
    use crate::tests::shared::blocks::fake_valid_block_proposal_successor_for_test;
    use crate::tests::shared_tokio_runtime;

    #[apply(shared_tokio_runtime)]
    async fn block_may_lack_its_proof_but_nothing_else() {
        let network = Network::Testnet(42);
        let genesis = Block::genesis(network);
        let timestamp = genesis.header().timestamp + Timestamp::hours(1);
        let seed = StdRng::seed_from_u64(5559201).random();
        let block =
            fake_valid_block_proposal_successor_for_test(&genesis, timestamp, seed, network).await;
        let proof_hash = BlockProof::OnlyHash(block.proof.hash());
        let with = |appendix: &BlockAppendix, proof: &BlockProof| {
            Block::new(
                *block.header(),
                block.body().clone(),
                appendix.clone(),
                proof.clone(),
            )
        };

        let validator = BlockValidator::Production { network };
        let no_claims = BlockAppendix::default();
        for (candidate, is_valid) in [
            (with(block.appendix(), &block.proof), true),
            (with(block.appendix(), &proof_hash), true),
            (with(block.appendix(), &BlockProof::Invalid), false),
            (with(&no_claims, &proof_hash), false),
        ] {
            assert_eq!(is_valid, validator.verify(&candidate, &genesis).await);
        }
    }
}
