use neptune_consensus::block::block_transaction::BlockOrRegularTransaction;
use neptune_consensus::block::block_transaction::BlockTransaction;
use neptune_consensus::block::validity::block_primitive_witness::BlockPrimitiveWitness;
use neptune_consensus::block::validity::block_proof_witness::BlockProofWitness;
use neptune_consensus::block::Block;
use neptune_consensus::block::BlockProof;
use neptune_consensus::consensus_rule_set::ConsensusRuleSet;
use neptune_consensus::transaction::validity::neptune_proof::Proof;
use neptune_consensus::transaction::validity::tasm::single_proof::merge_branch::MergeWitness;
use neptune_consensus::transaction::Transaction;
use neptune_consensus::transaction::TransactionProof;
use neptune_primitives::network::Network;
use neptune_primitives::timestamp::Timestamp;
use neptune_wallet::address::ReceivingAddress;
use neptune_wallet::composer_parameters::prepare_coinbase_transaction_stateless;
use neptune_wallet::composer_parameters::ComposerParameters;
use neptune_wallet::transaction_details::TransactionDetails;
use neptune_wallet::transaction_output::TxOutputList;
use rand::rngs::StdRng;
use rand::RngExt;
use rand::SeedableRng;

#[derive(Debug, Clone, Copy)]
pub(crate) struct MockBlockGenerator;

impl MockBlockGenerator {
    /// Create a fake block proposal; will pass `is_valid` but fail pow-check. Will
    /// be a valid block except for proof and PoW.
    pub fn mock_block_from_tx_without_pow(
        predecessor: Block,
        block_tx: BlockTransaction,
        guesser_address: ReceivingAddress,
        network: Network,
    ) -> Block {
        let timestamp = block_tx.kernel().timestamp;

        let primitive_witness = BlockPrimitiveWitness::new(predecessor, block_tx, network);

        let body = primitive_witness.body().to_owned();
        let mut header = primitive_witness.header(timestamp, network.target_block_interval());
        header.guesser_receiver_data.receiver_digest = guesser_address.privacy_digest();
        header.guesser_receiver_data.lock_script_hash = guesser_address.lock_script_hash();

        let (appendix, proof) = {
            let block_proof_witness = BlockProofWitness::produce(primitive_witness, vec![]);
            let appendix = block_proof_witness.appendix();
            (appendix, BlockProof::SingleProof(Proof::valid_mock()))
        };

        Block::new(header, body, appendix, proof)
    }

    /// Create a `Transaction` from `TransactionDetails` such that verification
    /// seems to pass but without the hassle of producing a proof for it. Behind the
    /// scenes, this method updates the true claims cache, such that the call to
    /// `triton_vm::verify` will be by-passed.
    fn mock_transaction_from_details(transaction_details: &TransactionDetails) -> Transaction {
        let kernel = transaction_details.primitive_witness().kernel;

        Transaction {
            kernel,
            proof: TransactionProof::SingleProof(Proof::valid_mock()),
        }
    }

    /// Merge two transactions for tests, without proving but such that the
    /// result seems valid.
    fn fake_merge_block_transactions_for_tests(
        lhs: BlockOrRegularTransaction,
        rhs: Transaction,
        shuffle_seed: [u8; 32],
        consensus_rule_set: ConsensusRuleSet,
    ) -> BlockTransaction {
        assert!(
            lhs.proof().is_single_proof(),
            "Argument2 must be single-proof-backed transaction"
        );
        assert!(
            rhs.proof.is_single_proof(),
            "Argument2 must be single-proof-backed transaction"
        );

        let inputs =
            BlockTransaction::merged_inputs_with_chunk_data(&lhs, &rhs, consensus_rule_set)
                .expect("a block transaction's inputs unpack");
        let merge_witness =
            MergeWitness::for_composition(lhs, rhs, shuffle_seed, consensus_rule_set);
        let new_kernel = merge_witness.new_kernel.clone();

        BlockTransaction::with_chunk_data_from(
            new_kernel.try_into().unwrap(),
            TransactionProof::SingleProof(Proof::invalid()),
            inputs,
            consensus_rule_set,
        )
        .expect("the merged inputs come from the merged transactions")
    }

    /// Create a block-transaction with a bogus proof but such that `verify` passes.
    /// note: pub(crate) for now so we don't expose ComposerParameters.
    pub fn create_mock_block_transaction(
        network: Network,
        predecessor_block: &Block,
        composer_parameters: ComposerParameters,
        timestamp: Timestamp,
        shuffle_seed: [u8; 32],
        mut selected_mempool_txs: Vec<Transaction>,
    ) -> (BlockTransaction, TxOutputList) {
        let (composer_txos, transaction_details) = prepare_coinbase_transaction_stateless(
            predecessor_block,
            composer_parameters,
            timestamp,
            network,
        );

        let coinbase_transaction = Self::mock_transaction_from_details(&transaction_details);

        if selected_mempool_txs.is_empty() {
            // create the nop-tx and merge into the coinbase transaction to set the
            // merge bit to allow the tx to be included in a block.
            let nop_details = TransactionDetails::nop(
                predecessor_block.mutator_set_accumulator_after().unwrap(),
                timestamp,
                network,
            );
            let nop_transaction = Self::mock_transaction_from_details(&nop_details);

            selected_mempool_txs = vec![nop_transaction];
        }

        let consensus_rule_set =
            ConsensusRuleSet::infer_from(network, predecessor_block.header().height.next());
        let mut block_transaction = coinbase_transaction.into();
        let mut rng = StdRng::from_seed(shuffle_seed);
        for tx_to_include in selected_mempool_txs {
            block_transaction = Self::fake_merge_block_transactions_for_tests(
                block_transaction,
                tx_to_include,
                rng.random(),
                consensus_rule_set,
            )
            .into();
        }

        (
            block_transaction
                .try_into()
                .expect("Merged should be done at least once"),
            composer_txos,
        )
    }

    /// Create a mock block with coinbase going to self.
    ///
    /// For reg-test mode purposes.
    ///
    /// The block will pass the Block::is_valid() function, but will not have a
    /// valid proof-of-work.
    ///
    /// The associated (claim, proof) pair will pass `triton_vm::verify`,
    /// only if the network is regtest.  (The proof is mocked).
    pub(crate) fn mock_successor_no_pow(
        predecessor: Block,
        composer_parameters: ComposerParameters,
        guesser_address: ReceivingAddress,
        timestamp: Timestamp,
        seed: [u8; 32],
        mempool_tx: Vec<Transaction>,
        network: Network,
    ) -> (Block, TxOutputList) {
        let mut rng = StdRng::from_seed(seed);

        let (block_tx, composer_tx_outputs) = Self::create_mock_block_transaction(
            network,
            &predecessor,
            composer_parameters,
            timestamp,
            rng.random(),
            mempool_tx,
        );

        let prev_height = predecessor.header().height;

        let block =
            Self::mock_block_from_tx_without_pow(predecessor, block_tx, guesser_address, network);
        let new_height = block.header().height;

        tracing::debug!(
            "new mock block has height: {new_height}, prev block height: {prev_height}",
        );

        assert_eq!(new_height, prev_height + 1);

        (block, composer_tx_outputs)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use itertools::Itertools;
    use neptune_consensus::transaction::primitive_witness::PrimitiveWitness;
    use neptune_mutator_set::removal_record::removal_record_list::RemovalRecordList;
    use neptune_mutator_set::removal_record::RemovalRecord;
    use proptest::strategy::Strategy;
    use proptest::strategy::ValueTree;
    use proptest::test_runner::TestRunner;

    use super::*;

    /// A mock block transaction keeps the chunk data that zeta strips from its
    /// kernel, also when more transactions are merged into it. Without it, the
    /// mock claims about the block's removals cannot be computed.
    #[test]
    fn mock_merges_keep_stripped_chunk_data() {
        let rules = ConsensusRuleSet::HardforkZeta;
        let witnesses = PrimitiveWitness::arbitrary_tuple_with_matching_mutator_sets([
            (3, 2, 1),
            (2, 1, 0),
            (2, 1, 0),
        ])
        .new_tree(&mut TestRunner::deterministic())
        .unwrap()
        .current();
        let [first, second, third] = witnesses.map(|witness| Transaction {
            kernel: witness.kernel,
            proof: TransactionProof::SingleProof(Proof::valid_mock()),
        });
        let by_index_set = |inputs: Vec<RemovalRecord>| {
            inputs
                .into_iter()
                .sorted_by_key(|input| input.absolute_indices.to_array())
                .collect_vec()
        };
        let unpack = |inputs: &[RemovalRecord]| {
            let inputs = RemovalRecordList::try_unpack(inputs.to_vec(), rules.allow_big_chunks());
            by_index_set(inputs.unwrap())
        };

        let mut inputs = first.kernel.inputs.clone();
        let mut merged = BlockOrRegularTransaction::from(first);
        for next in [second, third] {
            inputs.extend(next.kernel.inputs.clone());
            let block_transaction = MockBlockGenerator::fake_merge_block_transactions_for_tests(
                merged,
                next,
                rand::random(),
                rules,
            );
            assert_eq!(
                by_index_set(inputs.clone()),
                unpack(block_transaction.inputs_with_chunk_data())
            );
            assert_ne!(
                by_index_set(inputs.clone()),
                unpack(&block_transaction.kernel().inputs),
                "the test needs inputs with chunk data"
            );
            merged = block_transaction.into();
        }
    }
}
