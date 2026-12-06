//! The scanner against `neptune-core`'s wallet, on RegTest.

use std::collections::HashSet;

use neptune_cash::api::export::GlobalStateLock;
use neptune_consensus::block::Block;
use neptune_consensus::block::MINING_REWARD_TIME_LOCK_PERIOD;
use neptune_consensus::transaction::announcement::Announcement;
use neptune_consensus::transaction::transparent_input::TransparentInput;
use neptune_consensus::transaction::utxo::Utxo;
use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;
use neptune_database::storage::storage_vec::traits::StorageVecBase;
use neptune_defi::chain::ObservedBlock;
use neptune_defi::wallet::keys::SeedManager;
use neptune_defi::wallet::scan::FoundUtxo;
use neptune_defi::wallet::scan::Scanner;
use neptune_mutator_set::mutator_set_accumulator::MutatorSetAccumulator;
use neptune_mutator_set::removal_record::absolute_index_set::AbsoluteIndexSet;
use neptune_primitives::data_directory::DataDirectory;
use neptune_rpc_api::api::rpc::RpcApi;
use neptune_rpc_api::model::mining::RpcPrimitiveWitness;
use neptune_rpc_client::http::HttpClient;
use neptune_wallet::address::KeyType;
use neptune_wallet::incoming_utxo::IncomingUtxo;
use neptune_wallet::scan_mode_configuration::ScanModeConfiguration;
use neptune_wallet::transaction_details::TransactionDetails;
use neptune_wallet::transaction_output::TxOutput;
use neptune_wallet::unlocked_utxo::UnlockedUtxo;
use num_traits::CheckedSub;
use num_traits::Zero;
use tasm_lib::prelude::Digest;
use tasm_lib::prelude::Tip5;

use common::mine_block;
use common::start_node_with_flags;
use common::NETWORK;

mod common;

/// On the blocks of a RegTest chain and the node's 18-word phrase, the
/// scanner finds exactly the UTXOs that the node's wallet holds, and marks
/// spent exactly those that it marks spent.
///
/// The node composes and guesses the first blocks, so the chain carries
/// composer and guesser rewards, the composer's notified off chain. Then the node pays itself twice, notified on
/// chain, to a receiving address and to a viewing-address key, spending a
/// guesser reward each time.
#[tokio::test(flavor = "multi_thread")]
async fn the_scanner_finds_what_neptune_cores_wallet_finds() {
    // Composed off chain, the composer's rewards carry no notification, so
    // that only the guesser fraction finds them.
    let (client, mut state) = start_node_with_flags(&["--fee-notification", "off-chain"]).await;
    let seed_manager = node_seed_manager(&state).await;
    let mut blocks = vec![];
    for _ in 0..3 {
        blocks.push(mine_block(&mut state).await);
    }
    for spent in 0..2 {
        let spent = blocks[spent].clone();
        let amount = NativeCurrencyAmount::coins(1);
        blocks.push(pay_self(&client, &mut state, &seed_manager, &spent, amount).await);
    }

    let guesser_fraction = state.lock_guard().await.cli().guesser_fraction;
    let mut scanner = Scanner::new(
        node_seed_manager(&state).await,
        ScanModeConfiguration::default().num_future_keys() as u64,
        Some(guesser_fraction),
    );
    let mut found = vec![];
    let mut tracked = HashSet::new();
    let mut spent = HashSet::new();
    for block in &blocks {
        let scanned = scanner.scan(&ObservedBlock::from(block), &tracked);
        tracked.extend(scanned.found.iter().map(FoundUtxo::absolute_index_set));
        spent.extend(scanned.spent);
        found.extend(scanned.found);
    }

    let monitored = state
        .lock_guard()
        .await
        .wallet_state
        .wallet_db
        .monitored_utxos()
        .get_all()
        .await;
    // `MonitoredUtxoSpentStatus` cannot be named outside `neptune-core`, so
    // its debug string tells whether a UTXO is spent.
    let by_node: Vec<(FoundUtxo, bool)> = monitored
        .iter()
        .map(|monitored| {
            let found = FoundUtxo {
                incoming: IncomingUtxo {
                    utxo: monitored.utxo.clone(),
                    sender_randomness: monitored.sender_randomness,
                    receiver_preimage: monitored.receiver_preimage,
                    is_guesser_fee: false,
                },
                aocl_leaf_index: monitored.aocl_leaf_index,
            };
            let spent = !format!("{:?}", monitored.spent).starts_with("Unspent");
            (found, spent)
        })
        .collect();
    let expected: HashSet<_> = by_node.iter().map(|(found, _)| found.clone()).collect();
    assert_eq!(expected, found.iter().cloned().collect::<HashSet<_>>());
    assert_eq!(expected.len(), found.len(), "a UTXO was found twice");

    let expected_spent: HashSet<_> = by_node
        .iter()
        .filter(|(_, spent)| *spent)
        .map(|(found, _)| found.absolute_index_set())
        .collect();
    assert!(!expected_spent.is_empty());
    assert_eq!(expected_spent, spent);

    // Every kind of UTXO occurs: two guesser rewards per block; the
    // composer's rewards of the blocks the node composed, which a scanner
    // without the guesser fraction misses; and the four payments, announced
    // to keys other than the one rewards go to.
    let guesser = found.iter().filter(|found| found.incoming.is_guesser_fee);
    assert_eq!(2 * blocks.len(), guesser.count());
    let mut without_composer = Scanner::new(
        node_seed_manager(&state).await,
        ScanModeConfiguration::default().num_future_keys() as u64,
        None,
    );
    let found_without_composer: usize = blocks
        .iter()
        .map(|block| {
            without_composer
                .scan(&ObservedBlock::from(block), &HashSet::new())
                .found
                .len()
        })
        .sum();
    assert!(found_without_composer < found.len());
    let reward_lock = seed_manager
        .spending_key(KeyType::Generation, 0)
        .unwrap()
        .lock_script_hash();
    let paid = found
        .iter()
        .filter(|found| found.incoming.utxo.lock_script_hash() != reward_lock);
    assert_eq!(4, paid.count());
}

/// The seed manager of the node's wallet.
async fn node_seed_manager(state: &GlobalStateLock) -> SeedManager {
    let data_dir = state.lock_guard().await.cli().data_dir.clone();
    let directory = DataDirectory::get(data_dir, NETWORK).unwrap();
    SeedManager::from_wallet_dat(&directory.wallet_directory_path()).unwrap()
}

/// Have the node mine a block whose coinbase transaction spends the liquid
/// guesser reward of `spent`, and pays `amount` to the node's next receiving
/// address and the rest of its liquid output to the node's next
/// viewing-address key, both notified on chain; and return that block.
///
/// A coinbase transaction stands in for a payment because it needs no proof
/// on RegTest. Half of its total output goes to a time-locked lock script no
/// one can unlock, as the coinbase rules demand.
async fn pay_self(
    client: &HttpClient,
    state: &mut GlobalStateLock,
    seed_manager: &SeedManager,
    spent: &Block,
    amount: NativeCurrencyAmount,
) -> Block {
    let parent = state.lock_guard().await.chain.tip().clone();
    let observed = ObservedBlock::from(spent);
    let (aocl_leaf_index, _, utxo) = observed
        .guesser_outputs()
        .find(|(_, _, utxo)| utxo.release_date().is_none())
        .unwrap();
    let utxo = utxo.clone();
    let guesser_key = seed_manager.spending_key(KeyType::Generation, 0).unwrap();
    let sender_randomness = spent.hash();
    let receiver_preimage = guesser_key.privacy_preimage();

    let absolute_index_set = AbsoluteIndexSet::compute(
        Tip5::hash(&utxo),
        sender_randomness,
        receiver_preimage,
        aocl_leaf_index,
    );
    let snapshot = client
        .restore_membership_proof(vec![absolute_index_set])
        .await
        .unwrap()
        .snapshot;
    assert_eq!(parent.hash(), snapshot.synced_hash);
    let membership_proof = snapshot.membership_proofs[0]
        .clone()
        .extract_ms_membership_proof(aocl_leaf_index, sender_randomness, receiver_preimage)
        .unwrap();
    let lustrations = Announcement::lustration_announcements(
        parent.header().pow.lustration_status().unwrap(),
        &[TransparentInput {
            utxo: utxo.clone(),
            aocl_leaf_index,
            sender_randomness,
            receiver_preimage,
        }],
    );

    let receiving_address = state
        .api_mut()
        .wallet_mut()
        .next_receiving_address(KeyType::Generation)
        .await
        .unwrap();
    let viewing_address = state
        .api_mut()
        .wallet_mut()
        .next_receiving_address(KeyType::ViewingAddress)
        .await
        .unwrap();
    let timestamp = parent.header().timestamp + NETWORK.minimum_block_time();
    let subsidy = Block::block_subsidy(parent.header().height.next());
    let total = subsidy + utxo.get_native_currency_amount();
    let locked = total.half();
    let change = total
        .checked_sub(&locked)
        .unwrap()
        .checked_sub(&amount)
        .unwrap();
    let details = TransactionDetails::new(
        UnlockedUtxo::unlock(
            utxo,
            guesser_key.lock_script_and_witness(),
            membership_proof,
        ),
        vec![
            TxOutput::onchain_native_currency(amount, rand::random(), receiving_address, true),
            TxOutput::onchain_native_currency_as_change(change, rand::random(), viewing_address),
            TxOutput::no_notification_as_change(
                Utxo::new_native_currency(Digest::default(), locked)
                    .with_time_lock(timestamp + MINING_REWARD_TIME_LOCK_PERIOD),
                rand::random(),
                rand::random(),
            ),
        ],
        NativeCurrencyAmount::zero(),
        Some(subsidy),
        timestamp,
        MutatorSetAccumulator::from(snapshot.synced_mutator_set),
        NETWORK,
    )
    .with_announcements(lustrations);
    let witness = details.primitive_witness();
    witness.validate().await.unwrap();

    client
        .set_coinbase_tx(Some(RpcPrimitiveWitness::from(&witness)))
        .await
        .unwrap();
    let block = mine_block(state).await;
    assert_eq!(1, block.body().transaction_kernel.inputs.len());
    block
}
