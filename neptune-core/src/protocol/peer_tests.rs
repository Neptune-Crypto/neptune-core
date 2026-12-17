//! Peer-type tests that depend on neptune-core's block-generation test helpers
//! (`fake_valid_sequence_of_blocks_for_tests`).

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use macro_rules_attr::apply;
    use neptune_consensus::block::Block;
    use neptune_p2p::peer::transfer_block::TransferBlock;
    use neptune_primitives::network::Network;
    use neptune_primitives::timestamp::Timestamp;
    use rand::rngs::StdRng;
    use rand::RngExt;
    use rand::SeedableRng;
    use tracing_test::traced_test;

    use crate::tests::shared::blocks::fake_valid_sequence_of_blocks_for_tests;
    use crate::tests::shared_tokio_runtime;

    // verify digest is the same after conversion from TransferBlock and back.
    #[apply(shared_tokio_runtime)]
    #[traced_test]
    async fn from_transfer_block() {
        let network = Network::Testnet(42);
        // note: we have to generate a block because TransferBlock::into() will
        // panic if it encounters the genesis block.
        let genesis = Block::genesis(network);
        let [block1] = fake_valid_sequence_of_blocks_for_tests(
            &genesis,
            Timestamp::hours(1),
            StdRng::seed_from_u64(5550001).random(),
            network,
        )
        .await;

        let transfer_block = TransferBlock::try_from(block1.clone()).unwrap();
        let new_block = Block::try_from(transfer_block).unwrap();
        assert_eq!(block1.hash(), new_block.hash());
    }
}
