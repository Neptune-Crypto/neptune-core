use divan::Bencher;
use neptune_cash::application::config::cli_args;
use neptune_cash::bench_helpers::devops_global_state_genesis;
use neptune_cash::bench_helpers::next_block_incoming_utxos;
use neptune_cash::state::GlobalState;
use neptune_consensus::block::Block;
use neptune_consensus::block::BlockProof;
use neptune_consensus::transaction::validity::neptune_proof::NeptuneProof;
use neptune_primitives::network::Network;
use neptune_primitives::timestamp::Timestamp;
use neptune_wallet::address::KeyType;
use neptune_wallet::utxo_notification::UtxoNotificationMedium;

fn main() {
    divan::main();
}

/// Mock proofs are accepted on this network, so [`Block::validate`] runs every
/// rule and verifies no STARK proof.
const NETWORK: Network = Network::RegTest;

/// A successor of the tip that spends the wallet's entire balance into
/// `num_outputs` outputs to the wallet itself, each announced on chain.
async fn next_block(global_state: &mut GlobalState, num_outputs: usize) -> Block {
    let own_address = global_state
        .wallet_state
        .next_unused_spending_key(KeyType::Generation)
        .await
        .to_address();
    let parent = global_state.chain.tip().to_owned();
    let timestamp = parent.header().timestamp + Timestamp::months(7);
    let (mut block, _) = next_block_incoming_utxos(
        &parent,
        own_address,
        num_outputs,
        global_state,
        timestamp,
        UtxoNotificationMedium::OnChain,
    )
    .await;
    block.set_proof(BlockProof::SingleProof(NeptuneProof::valid_mock()));

    block
}

/// A block with `num_puts` inputs, outputs and announcements, and its parent.
async fn big_block_and_parent(num_puts: usize) -> (Block, Block) {
    let cli_args = cli_args::Args::default_with_network(NETWORK);
    let mut global_state = devops_global_state_genesis(cli_args).await;
    let mut global_state = global_state.lock_guard_mut().await;

    // Split the premine into as many UTXOs as the big block has inputs. Then
    // spend them once more, because the outputs of block 1 must lustrate.
    for _ in 0..2 {
        let block = next_block(&mut global_state, num_puts).await;
        global_state.set_new_tip(block).await.unwrap();
    }

    let parent = global_state.chain.tip().to_owned();
    let block = next_block(&mut global_state, num_puts).await;
    let transaction_kernel = &block.body().transaction_kernel;
    assert_eq!(num_puts, transaction_kernel.inputs.len());
    assert_eq!(num_puts, transaction_kernel.outputs.len());
    assert!(num_puts <= transaction_kernel.announcements.len());

    (block, parent)
}

fn validate(bencher: Bencher, num_puts: usize) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (block, parent) = rt.block_on(big_block_and_parent(num_puts));
    let now = block.header().timestamp;

    bencher.bench_local(|| {
        rt.block_on(block.validate(&parent, now, NETWORK)).unwrap();
    });
}

#[divan::bench(sample_count = 10)]
fn validate_block_with_1000_inputs_and_outputs(bencher: Bencher) {
    validate(bencher, 1000);
}
