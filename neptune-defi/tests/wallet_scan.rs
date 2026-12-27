//! The wallet against a RegTest node: the scanner against `neptune-core`'s
//! wallet, catching up, and building transactions.

use std::collections::HashSet;

use neptune_cash::api::export::GlobalStateLock;
use neptune_consensus::block::Block;
use neptune_consensus::block::MINING_REWARD_TIME_LOCK_PERIOD;
use neptune_consensus::chaintx::cast::cast;
use neptune_consensus::chaintx::chain::chain;
use neptune_consensus::chaintx::forge::forge;
use neptune_consensus::consensus_rule_set::ConsensusRuleSet;
use neptune_consensus::proof_abstractions::tasm::program::TritonProgram;
use neptune_consensus::proof_abstractions::triton_vm_job_queue::vm_job_queue;
use neptune_consensus::transaction::announcement::Announcement;
use neptune_consensus::transaction::primitive_witness::PrimitiveWitness;
use neptune_consensus::transaction::transparent_input::TransparentInput;
use neptune_consensus::transaction::utxo::Utxo;
use neptune_consensus::transaction::validity::single_proof::fix_link_tx;
use neptune_consensus::transaction::validity::single_proof::SingleProof;
use neptune_consensus::transaction::Transaction;
use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;
use neptune_database::storage::storage_vec::traits::StorageVecBase;
use neptune_defi::chain::ObservedBlock;
use neptune_defi::driver::Chain;
use neptune_defi::driver::Driver;
use neptune_defi::driver::RpcChain;
use neptune_defi::wallet::build::consolidate;
use neptune_defi::wallet::build::default_fee;
use neptune_defi::wallet::build::send;
use neptune_defi::wallet::build::BuildError;
use neptune_defi::wallet::build::Recipient;
use neptune_defi::wallet::build::Signer;
use neptune_defi::wallet::keys::CoinTypeNode;
use neptune_defi::wallet::keys::Phrase;
use neptune_defi::wallet::keys::SeedManager;
use neptune_defi::wallet::prove::proof_job_options;
use neptune_defi::wallet::prove::prove;
use neptune_defi::wallet::prove::submit;
use neptune_defi::wallet::prove::SubmitError;
use neptune_defi::wallet::scan::FoundUtxo;
use neptune_defi::wallet::scan::PublicKeys;
use neptune_defi::wallet::scan::Scanner;
use neptune_defi::wallet::signing::MlDsaKey;
use neptune_defi::wallet::state::load;
use neptune_defi::wallet::state::save;
use neptune_defi::wallet::state::transaction_id;
use neptune_defi::wallet::state::Accounts;
use neptune_defi::wallet::state::Outcome;
use neptune_defi::wallet::state::Payment;
use neptune_mutator_set::mutator_set_accumulator::MutatorSetAccumulator;
use neptune_mutator_set::removal_record::absolute_index_set::AbsoluteIndexSet;
use neptune_primitives::block_height::BlockHeight;
use neptune_primitives::data_directory::DataDirectory;
use neptune_primitives::mast_hash::MastHash;
use neptune_primitives::timestamp::Timestamp;
use neptune_rpc_api::api::rpc::RpcApi;
use neptune_rpc_api::api::rpc::SubmitTransactionError;
use neptune_rpc_api::model::mining::RpcPrimitiveWitness;
use neptune_rpc_client::http::HttpClient;
use neptune_wallet::address::generation_address::GenerationSpendingKey;
use neptune_wallet::address::KeyType;
use neptune_wallet::address::ReceivingAddress;
use neptune_wallet::chained_transaction_details::ChainedTransactionDetails;
use neptune_wallet::chained_transaction_details::ThruputInput;
use neptune_wallet::incoming_utxo::IncomingUtxo;
use neptune_wallet::scan_mode_configuration::ScanModeConfiguration;
use neptune_wallet::transaction_details::TransactionDetails;
use neptune_wallet::transaction_output::TxOutput;
use neptune_wallet::unlocked_utxo::UnlockedUtxo;
use neptune_wallet::utxo_notification::UtxoNotificationMethod;
use neptune_wallet::utxo_notification::UtxoNotificationPayload;
use num_traits::CheckedSub;
use num_traits::Zero;
use tasm_lib::prelude::Digest;
use tasm_lib::prelude::Tip5;

use common::mine_block;
use common::start_node;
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

/// Catching up from the genesis block finds exactly the UTXOs and spends that
/// following the chain block by block finds, also when the wallet stops
/// halfway, saves its state, and catches up again after a restart.
#[tokio::test(flavor = "multi_thread")]
async fn catching_up_finds_what_following_the_chain_finds() {
    let (client, mut state) = start_node_with_flags(&["--fee-notification", "off-chain"]).await;
    let seed_manager = node_seed_manager(&state).await;
    let data_dir = state.lock_guard().await.cli().data_dir.clone();
    let wallet_directory = DataDirectory::get(data_dir, NETWORK)
        .unwrap()
        .wallet_directory_path();
    let guesser_fraction = state.lock_guard().await.cli().guesser_fraction;
    let wallet = || {
        Accounts::single(Scanner::new(
            SeedManager::from_wallet_dat(&wallet_directory).unwrap(),
            ScanModeConfiguration::default().num_future_keys() as u64,
            Some(guesser_fraction),
        ))
    };
    let chain = RpcChain {
        client: client.clone(),
    };

    let genesis = state.lock_guard().await.chain.tip().clone();
    let mut following = Driver::new(wallet(), 10);
    following.on_block(genesis.hash(), &chain).await.unwrap();
    let mut blocks = vec![];
    for _ in 0..3 {
        let block = mine_block(&mut state).await;
        following.on_block(block.hash(), &chain).await.unwrap();
        blocks.push(block);
    }

    let mut stopped = Driver::new(wallet(), 10);
    stopped
        .catch_up(BlockHeight::genesis(), &chain)
        .await
        .unwrap();
    let path = wallet_directory.join("defi-account-0.json");
    save(&stopped, &path, None).unwrap();
    drop(stopped);

    for spent in &blocks[..2] {
        let amount = NativeCurrencyAmount::coins(1);
        let block = pay_self(&client, &mut state, &seed_manager, spent, amount).await;
        following.on_block(block.hash(), &chain).await.unwrap();
    }

    let mut resumed = load(
        &path,
        None,
        Accounts::single(Scanner::new(
            SeedManager::from_wallet_dat(&wallet_directory).unwrap(),
            ScanModeConfiguration::default().num_future_keys() as u64,
            Some(guesser_fraction),
        )),
        10,
    )
    .unwrap()
    .unwrap();
    resumed
        .catch_up(BlockHeight::genesis(), &chain)
        .await
        .unwrap();
    let mut fresh = Driver::new(wallet(), 10);
    fresh
        .catch_up(BlockHeight::genesis(), &chain)
        .await
        .unwrap();

    let utxos = following.state().first().utxos();
    assert!(utxos.iter().any(|utxo| utxo.spent_in.is_some()));
    assert!(utxos.iter().any(|utxo| utxo.spent_in.is_none()));
    for driver in [&resumed, &fresh] {
        assert_eq!(utxos, driver.state().first().utxos());
        assert_eq!(following.tip(), driver.tip());
    }
}

/// A wallet that caught up on the chain of `client`, of the node's 18-word
/// phrase.
async fn caught_up(client: &HttpClient, state: &GlobalStateLock) -> Driver<Accounts> {
    let guesser_fraction = state.lock_guard().await.cli().guesser_fraction;
    let scanner = Scanner::new(
        node_seed_manager(state).await,
        ScanModeConfiguration::default().num_future_keys() as u64,
        Some(guesser_fraction),
    );
    let mut driver = Driver::new(Accounts::single(scanner), 10);
    let chain = RpcChain {
        client: client.clone(),
    };
    driver
        .catch_up(BlockHeight::genesis(), &chain)
        .await
        .unwrap();
    driver
}

/// The lock script hashes of a witness's outputs.
fn output_locks(witness: &PrimitiveWitness) -> Vec<Digest> {
    witness
        .output_utxos
        .utxos
        .iter()
        .map(Utxo::lock_script_hash)
        .collect()
}

/// On a RegTest chain, the node's 18-word phrase builds a send and a
/// consolidation that validate as primitive witnesses, with the default fee
/// of their inputs, the change going to its first viewing-address key. The
/// consolidation built after the send spends none of the send's reserved
/// inputs, and releasing the send's reservation makes them spendable again.
/// Both retire 6 to 7 hours after their timestamps, at a full hour.
#[tokio::test(flavor = "multi_thread")]
async fn an_18_word_wallet_builds_valid_sends_and_consolidations() {
    let (client, mut state) = start_node().await;
    for _ in 0..3 {
        mine_block(&mut state).await;
    }
    let mut driver = caught_up(&client, &state).await;
    let change_lock = node_seed_manager(&state)
        .await
        .spending_key(KeyType::ViewingAddress, 0)
        .unwrap()
        .lock_script_hash();

    let recipient: ReceivingAddress = GenerationSpendingKey::derive_from_seed(rand::random())
        .to_address()
        .into();
    let payment = (
        Recipient::Address(recipient.clone()),
        NativeCurrencyAmount::coins(1),
    );
    let sent = send(
        driver.state_mut().first_mut(),
        None,
        &client,
        vec![payment],
        None,
        true,
        NETWORK,
    )
    .await
    .unwrap();
    let locks = output_locks(&sent);
    assert_eq!(2, locks.len());
    assert!(locks.contains(&recipient.lock_script_hash()));
    assert!(locks.contains(&change_lock));
    assert_eq!(default_fee(sent.input_utxos.utxos.len()), sent.kernel.fee);

    let consolidated = consolidate(
        driver.state_mut().first_mut(),
        None,
        &client,
        None,
        true,
        NETWORK,
    )
    .await
    .unwrap();
    assert!(consolidated.input_utxos.utxos.len() >= 2);
    assert_eq!(vec![change_lock], output_locks(&consolidated));
    assert_eq!(
        default_fee(consolidated.input_utxos.utxos.len()),
        consolidated.kernel.fee
    );
    for witness in [&sent, &consolidated] {
        let retirement = witness.kernel.earliest_retirement().unwrap();
        let lifetime = retirement - witness.kernel.timestamp;
        assert!(Timestamp::hours(6) <= lifetime && lifetime < Timestamp::hours(7));
        assert_eq!(0, retirement.to_millis() % Timestamp::hours(1).to_millis());
    }
    let inputs = |witness: &PrimitiveWitness| -> HashSet<AbsoluteIndexSet> {
        witness
            .kernel
            .inputs
            .iter()
            .map(|input| input.absolute_indices)
            .collect()
    };
    assert!(inputs(&sent).is_disjoint(&inputs(&consolidated)));
    assert_eq!(
        inputs(&sent)
            .union(&inputs(&consolidated))
            .copied()
            .collect::<HashSet<_>>(),
        driver.state().first().reserved()
    );

    driver
        .state_mut()
        .first_mut()
        .release(transaction_id(&sent.kernel));
    assert_eq!(inputs(&consolidated), driver.state().first().reserved());
}

/// Have the node mine a block that includes the transactions of its mempool,
/// and the wallet follow it.
async fn mine_mempool(
    client: &HttpClient,
    state: &mut GlobalStateLock,
    driver: &mut Driver<Accounts>,
) -> Block {
    state
        .api_mut()
        .regtest_mut()
        .mine_blocks_to_wallet(1, true)
        .await
        .unwrap();
    let block = state.lock_guard().await.chain.tip().clone();
    let chain = RpcChain {
        client: client.clone(),
    };
    driver.on_block(block.hash(), &chain).await.unwrap();
    block
}

/// On a RegTest chain, whose proofs are mock proofs, a send that the wallet
/// proves and submits is confirmed by the next block. So is one during whose
/// proving three blocks arrived, since the wallet updates it to the tip. One
/// that is four blocks behind the tip when it is submitted is refused, and its
/// inputs are spendable again.
#[tokio::test(flavor = "multi_thread")]
async fn sends_are_proven_submitted_and_confirmed() {
    let (client, mut state) = start_node().await;
    for _ in 0..4 {
        mine_block(&mut state).await;
    }
    let mut driver = caught_up(&client, &state).await;
    let recipient: ReceivingAddress = GenerationSpendingKey::derive_from_seed(rand::random())
        .to_address()
        .into();
    let payment = || {
        vec![(
            Recipient::Address(recipient.clone()),
            NativeCurrencyAmount::coins(1),
        )]
    };

    for blocks_while_proving in [0, 3] {
        let witness = send(
            driver.state_mut().first_mut(),
            None,
            &client,
            payment(),
            None,
            true,
            NETWORK,
        )
        .await
        .unwrap();
        let reserved = driver.state().first().reserved();
        assert!(!reserved.is_empty());
        for _ in 0..blocks_while_proving {
            mine_block(&mut state).await;
        }
        let transaction = prove(witness, &client, NETWORK).await.unwrap().transaction;
        let tip = state.lock_guard().await.chain.tip().clone();
        assert_eq!(
            tip.mutator_set_accumulator_after().unwrap().hash(),
            transaction.kernel.mutator_set_hash
        );
        let mut saved = vec![];
        submit(&mut driver, transaction, &client, |driver| {
            saved = driver.state().first().transactions().to_vec();
            Ok(())
        })
        .await
        .unwrap();
        assert!(saved.last().unwrap().submitted);
        assert_eq!(saved, driver.state().first().transactions());
        assert_eq!(reserved, driver.state().first().reserved());

        wait_for_mempool(&state).await;
        let block = mine_mempool(&client, &mut state, &mut driver).await;
        let spent: HashSet<_> = ObservedBlock::from(&block).spent.into_iter().collect();
        assert!(reserved.is_subset(&spent));
        let sent = driver.state().first().transactions().last().unwrap();
        assert_eq!(
            Some((Outcome::Confirmed, ObservedBlock::from(&block).id)),
            sent.outcome
        );
        assert_eq!(
            vec![Payment {
                address: recipient.to_bech32m(NETWORK).unwrap(),
                amount: NativeCurrencyAmount::coins(1),
                other_coins: vec![],
            }],
            sent.payments
        );
        assert!(driver.state().first().reserved().is_empty());
    }

    let witness = send(
        driver.state_mut().first_mut(),
        None,
        &client,
        payment(),
        None,
        true,
        NETWORK,
    )
    .await
    .unwrap();
    let transaction = prove(witness, &client, NETWORK).await.unwrap().transaction;
    for _ in 0..4 {
        mine_block(&mut state).await;
    }
    assert!(!driver.state().first().reserved().is_empty());
    assert!(matches!(
        submit(&mut driver, transaction, &client, |_| Ok(())).await,
        Err(SubmitError::Refused(SubmitTransactionError::NotConfirmable))
    ));
    assert!(driver.state().first().reserved().is_empty());
    assert_eq!(2, driver.state().first().transactions().len());
}

/// Wait until the node's mempool holds a transaction.
async fn wait_for_mempool(state: &GlobalStateLock) {
    let filled = async {
        while state.lock_guard().await.mempool().is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(30), filled)
        .await
        .expect("the transaction reaches the mempool");
}

/// A send of 1 coin to `recipient`, recorded by `driver` and proven.
async fn proven_send(
    driver: &mut Driver<Accounts>,
    client: &HttpClient,
    recipient: &GenerationSpendingKey,
) -> (PrimitiveWitness, Transaction) {
    let payment = (
        Recipient::Address(recipient.to_address().into()),
        NativeCurrencyAmount::coins(1),
    );
    let witness = send(
        driver.state_mut().first_mut(),
        None,
        client,
        vec![payment],
        None,
        true,
        NETWORK,
    )
    .await
    .unwrap();
    let transaction = prove(witness.clone(), client, NETWORK)
        .await
        .unwrap()
        .transaction;
    (witness, transaction)
}

/// A client of a node that does not answer.
fn unreachable_node() -> HttpClient {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    HttpClient::new(format!("http://{}", listener.local_addr().unwrap()))
}

/// The outcome of the transaction `driver` recorded last.
fn last_outcome(driver: &Driver<Accounts>) -> Option<Outcome> {
    let sent = driver.state().first().transactions().last().unwrap();
    sent.outcome.map(|(outcome, _)| outcome)
}

/// A transaction that the wallet cannot save, or has no record of, is not
/// sent. One whose submission had no answer counts as sent, also after a
/// restart and after the node refuses it later, and cannot be released; and a
/// wallet that was not running when it was confirmed finds that it was.
#[tokio::test(flavor = "multi_thread")]
async fn a_submission_that_fails_loses_no_transaction() {
    let (client, mut state) = start_node().await;
    for _ in 0..4 {
        mine_block(&mut state).await;
    }
    let mut driver = caught_up(&client, &state).await;
    let recipient = GenerationSpendingKey::derive_from_seed(rand::random());
    let data_dir = state.lock_guard().await.cli().data_dir.clone().unwrap();
    let path = data_dir.join("defi-account-0.json");

    let (_, transaction) = proven_send(&mut driver, &client, &recipient).await;
    let kernel = transaction.kernel.clone();
    // An attempt to send to this node gives another error, so neither of these
    // calls makes one.
    let not_saved = submit(
        &mut driver,
        transaction.clone(),
        &unreachable_node(),
        |_| Err(std::io::Error::other("the disk is full")),
    )
    .await;
    assert!(matches!(not_saved, Err(SubmitError::NotSaved(_))));
    assert!(!driver.state().first().transactions()[0].submitted);
    let mut without_record = caught_up(&client, &state).await;
    let not_recorded = submit(
        &mut without_record,
        transaction.clone(),
        &unreachable_node(),
        |_| Ok(()),
    )
    .await;
    assert!(matches!(not_recorded, Err(SubmitError::NotRecorded)));

    let unanswered = submit(
        &mut driver,
        transaction.clone(),
        &unreachable_node(),
        |driver| save(driver, &path, None),
    )
    .await;
    assert!(matches!(unanswered, Err(SubmitError::Unknown(_))));
    driver
        .state_mut()
        .first_mut()
        .release(transaction_id(&kernel));
    assert_eq!(1, driver.state().first().transactions().len());

    // The wallet stops; what it saved before sending has the transaction.
    drop(driver);
    let guesser_fraction = state.lock_guard().await.cli().guesser_fraction;
    let scanner = Scanner::new(
        node_seed_manager(&state).await,
        ScanModeConfiguration::default().num_future_keys() as u64,
        Some(guesser_fraction),
    );
    let mut driver = load(&path, None, Accounts::single(scanner), 10)
        .unwrap()
        .unwrap();
    assert!(driver.state().first().transactions()[0].submitted);
    assert!(!driver.state().first().reserved().is_empty());

    // Meanwhile the node has it after all.
    client
        .submit_transaction(transaction.clone().try_into().unwrap())
        .await
        .unwrap();
    wait_for_mempool(&state).await;
    state
        .api_mut()
        .regtest_mut()
        .mine_blocks_to_wallet(1, true)
        .await
        .unwrap();

    let block = state.lock_guard().await.chain.tip().clone();
    let spent = ObservedBlock::from(&block).spent;
    assert!(driver
        .state()
        .first()
        .reserved()
        .iter()
        .all(|input| spent.contains(input)));

    // Its inputs are spent now, so the node refuses it.
    let refused = submit(&mut driver, transaction, &client, |_| Ok(())).await;
    assert!(
        matches!(refused, Err(SubmitError::Refused(_))),
        "{refused:?}"
    );
    assert_eq!(1, driver.state().first().transactions().len());
    assert_eq!(None, last_outcome(&driver));

    let chain = RpcChain {
        client: client.clone(),
    };
    driver
        .catch_up(BlockHeight::genesis(), &chain)
        .await
        .unwrap();
    assert_eq!(Some(Outcome::Confirmed), last_outcome(&driver));
    assert!(driver.state().first().reserved().is_empty());
}

/// If two copies of a wallet send a payment from the same inputs, the one
/// whose transaction is confirmed reports it confirmed, and the other reports
/// a conflict.
#[tokio::test(flavor = "multi_thread")]
async fn two_copies_of_a_wallet_tell_their_transactions_apart() {
    let (client, mut state) = start_node().await;
    for _ in 0..3 {
        mine_block(&mut state).await;
    }
    let mut winner = caught_up(&client, &state).await;
    let mut loser = caught_up(&client, &state).await;
    let recipient = GenerationSpendingKey::derive_from_seed(rand::random());
    let (_, winning) = proven_send(&mut winner, &client, &recipient).await;
    let (_, losing) = proven_send(&mut loser, &client, &recipient).await;
    assert_eq!(
        winner.state().first().reserved(),
        loser.state().first().reserved()
    );

    let unanswered = submit(&mut loser, losing, &unreachable_node(), |_| Ok(())).await;
    assert!(matches!(unanswered, Err(SubmitError::Unknown(_))));
    submit(&mut winner, winning, &client, |_| Ok(()))
        .await
        .unwrap();
    wait_for_mempool(&state).await;
    let block = mine_mempool(&client, &mut state, &mut winner).await;
    let chain = RpcChain {
        client: client.clone(),
    };
    loser.on_block(block.hash(), &chain).await.unwrap();
    assert_eq!(Some(Outcome::Confirmed), last_outcome(&winner));
    assert_eq!(Some(Outcome::Conflicted), last_outcome(&loser));
}

/// A send is reported confirmed also if its recipient spent the payment before
/// it was confirmed, so that the block that contains it does not show the
/// payment's output.
#[tokio::test(flavor = "multi_thread")]
async fn a_send_is_confirmed_though_its_output_was_cut_through() {
    let (client, mut state) = start_node().await;
    for _ in 0..3 {
        mine_block(&mut state).await;
    }
    let mut driver = caught_up(&client, &state).await;
    let recipient = GenerationSpendingKey::derive_from_seed(rand::random());
    let (witness, transaction) = proven_send(&mut driver, &client, &recipient).await;
    let unanswered = submit(
        &mut driver,
        transaction.clone(),
        &unreachable_node(),
        |_| Ok(()),
    )
    .await;
    assert!(matches!(unanswered, Err(SubmitError::Unknown(_))));

    // The recipient chains a transaction that spends the payment to it.
    let position = output_locks(&witness)
        .iter()
        .position(|lock| *lock == recipient.lock_script_hash())
        .unwrap();
    let paid = IncomingUtxo {
        utxo: witness.output_utxos.utxos[position].clone(),
        sender_randomness: witness.output_sender_randomnesses[position],
        receiver_preimage: recipient.receiver_preimage(),
        is_guesser_fee: false,
    };
    let payment = paid.addition_record();
    assert!(transaction.kernel.outputs.contains(&payment));
    let next = GenerationSpendingKey::derive_from_seed(rand::random()).to_address();
    let spend = ChainedTransactionDetails {
        thruput_inputs: vec![ThruputInput {
            incoming_utxo: paid,
            lock_script_and_witness: recipient.lock_script_and_witness(),
        }],
        tx_outputs: vec![TxOutput::onchain_native_currency(
            NativeCurrencyAmount::coins(1),
            rand::random(),
            next.into(),
            false,
        )]
        .into(),
        fee: NativeCurrencyAmount::zero(),
        timestamp: transaction.kernel.timestamp,
        mutator_set_accumulator: witness.mutator_set_accumulator.clone(),
        network: NETWORK,
    }
    .link_primitive_witness();
    spend.validate().await.unwrap();

    let height = state.lock_guard().await.chain.tip().header().height;
    let rules = ConsensusRuleSet::infer_from(NETWORK, height.next());
    let single_proof = SingleProof::new(rules).hash();
    let options = || proof_job_options(NETWORK);
    let left = cast(transaction, single_proof, rules, vm_job_queue(), options())
        .await
        .unwrap();
    let right = forge(&spend, single_proof, rules, vm_job_queue(), options())
        .await
        .unwrap();
    let chained = chain(
        left,
        right,
        single_proof,
        rules,
        rand::random(),
        vm_job_queue(),
        options(),
    )
    .await
    .unwrap();
    let chained = fix_link_tx(chained, rules, vm_job_queue(), options())
        .await
        .unwrap();
    assert!(!chained.kernel.outputs.contains(&payment));

    client
        .submit_transaction(chained.try_into().unwrap())
        .await
        .unwrap();
    wait_for_mempool(&state).await;
    let block = mine_mempool(&client, &mut state, &mut driver).await;
    assert!(!block.body().transaction_kernel.outputs.contains(&payment));
    assert_eq!(Some(Outcome::Confirmed), last_outcome(&driver));
}

/// On a RegTest chain, an account of a 24-word phrase builds a send and a
/// consolidation of the UTXOs of its ML-DSA variants that validate as
/// primitive witnesses, signed by its signing keys, the change going to the
/// ML-DSA variant of its first unused viewing-address key; and without its
/// signer it builds none.
#[tokio::test(flavor = "multi_thread")]
async fn a_24_word_account_builds_valid_sends_and_consolidations() {
    let (client, mut state) = start_node().await;

    // Block 1 pays the receiving-address variant at index 0 and the
    // viewing-address variant at index 0.
    let genesis = state.lock_guard().await.chain.tip().clone();
    let timestamp = Timestamp::now();
    let subsidy = Block::block_subsidy(genesis.header().height.next());
    let paid = NativeCurrencyAmount::coins(3);
    let (to_receiving, receiving_announcement) = pay(&variant(KeyType::Generation, 0), paid);
    let (to_viewing, viewing_announcement) = pay(
        &variant(KeyType::ViewingAddress, 0),
        subsidy.half().checked_sub(&paid).unwrap(),
    );
    let funding = TransactionDetails::new_with_coinbase(
        vec![
            to_receiving,
            to_viewing,
            burnt_and_locked(subsidy.half(), timestamp),
        ],
        subsidy,
        NativeCurrencyAmount::zero(),
        timestamp,
        genesis.mutator_set_accumulator_after().unwrap(),
        NETWORK,
    )
    .with_announcements([receiving_announcement, viewing_announcement]);
    client
        .set_coinbase_tx(Some(RpcPrimitiveWitness::from(
            &funding.primitive_witness(),
        )))
        .await
        .unwrap();
    mine_block(&mut state).await;

    let (seed_manager, public_keys) = account();
    let mut driver = Driver::new(
        Accounts::single(Scanner::ml_dsa(seed_manager, public_keys, 5)),
        10,
    );
    let chain = RpcChain {
        client: client.clone(),
    };
    driver
        .catch_up(BlockHeight::genesis(), &chain)
        .await
        .unwrap();
    assert_eq!(2, driver.state().first().utxos().len());

    let node = coin_type_node();
    let signer = Signer {
        node: &node,
        account: 0,
    };
    let change_lock = variant(KeyType::ViewingAddress, 1)
        .lock()
        .lock_script()
        .hash();
    let recipient = variant(KeyType::Generation, 7).to_address();
    let payment = || {
        (
            Recipient::LockScriptHash(recipient.clone()),
            NativeCurrencyAmount::coins(1),
        )
    };

    assert!(matches!(
        send(
            driver.state_mut().first_mut(),
            None,
            &client,
            vec![payment()],
            None,
            true,
            NETWORK
        )
        .await,
        Err(BuildError::NoSigner)
    ));

    let witness = send(
        driver.state_mut().first_mut(),
        Some(signer),
        &client,
        vec![payment()],
        None,
        true,
        NETWORK,
    )
    .await
    .unwrap();
    let locks = output_locks(&witness);
    assert_eq!(2, locks.len());
    assert!(locks.contains(&recipient.lock_script_hash()));
    assert!(locks.contains(&change_lock));

    // The send reserved one of the two UTXOs, which leaves nothing to
    // consolidate until its reservation is released.
    assert!(matches!(
        consolidate(
            driver.state_mut().first_mut(),
            Some(signer),
            &client,
            None,
            true,
            NETWORK
        )
        .await,
        Err(BuildError::NothingToConsolidate)
    ));
    driver
        .state_mut()
        .first_mut()
        .release(transaction_id(&witness.kernel));
    let witness = consolidate(
        driver.state_mut().first_mut(),
        Some(signer),
        &client,
        None,
        true,
        NETWORK,
    )
    .await
    .unwrap();
    assert_eq!(2, witness.input_utxos.utxos.len());
    assert_eq!(vec![change_lock], output_locks(&witness));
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

const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon \
    abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
    abandon abandon abandon abandon abandon art";

/// The node `m/44'/C'` of the phrase.
fn coin_type_node() -> CoinTypeNode {
    Phrase::parse(PHRASE).unwrap().coin_type_node("").unwrap()
}

/// The seed manager of account 0 of the phrase, and the public keys of its
/// signing keys.
fn account() -> (SeedManager, PublicKeys) {
    let node = coin_type_node();
    let entropy = node.viewing_node(0).unwrap().viewing_entropy();
    let public_keys: PublicKeys = Box::new(move |index| {
        node.signing_key(0, index.try_into().unwrap())
            .unwrap()
            .public_key()
    });

    (SeedManager::viewing(entropy), public_keys)
}

/// Account 0's ML-DSA variant of the key of type `key_type` at `index`.
fn variant(key_type: KeyType, index: u64) -> MlDsaKey {
    let (seed_manager, public_keys) = account();
    seed_manager.ml_dsa_key(key_type, index, &public_keys(index))
}

/// An output paying `amount` to `variant`, and the announcement that notifies
/// its key on chain: through the variant's lock-script-hash address for a
/// receiving-address key, and through the key's own address, with the
/// variant's lock script hash in the UTXO, for a viewing-address key, which
/// has no address of its own.
fn pay(variant: &MlDsaKey, amount: NativeCurrencyAmount) -> (TxOutput, Announcement) {
    let sender_randomness = rand::random();
    let (lock_script_hash, receiver_digest) = match variant.key() {
        key if KeyType::from(key) == KeyType::Generation => {
            let address = variant.to_address();
            (address.lock_script_hash(), address.receiver_postimage())
        }
        key => (
            variant.lock().lock_script().hash(),
            key.to_address().privacy_digest(),
        ),
    };
    let utxo = Utxo::new_native_currency(lock_script_hash, amount);
    let payload = UtxoNotificationPayload::new(utxo.clone(), sender_randomness);
    let announcement = match variant.key() {
        key if KeyType::from(key) == KeyType::Generation => {
            variant.to_address().generate_announcement(&payload)
        }
        key => key.to_address().generate_announcement(payload),
    };
    let output = TxOutput::new(
        utxo,
        sender_randomness,
        receiver_digest,
        UtxoNotificationMethod::None,
        false,
        false,
    );

    (output, announcement)
}

/// An output of `locked` coins, time-locked from `timestamp` on as the
/// coinbase rules demand, to a lock script no one can unlock.
fn burnt_and_locked(locked: NativeCurrencyAmount, timestamp: Timestamp) -> TxOutput {
    TxOutput::no_notification_as_change(
        Utxo::new_native_currency(Digest::default(), locked)
            .with_time_lock(timestamp + MINING_REWARD_TIME_LOCK_PERIOD),
        rand::random(),
        rand::random(),
    )
}

/// On RegTest blocks read over JSON-RPC, an account of a 24-word phrase finds
/// exactly the UTXOs paid to the ML-DSA variants of its keys, at the leafs
/// the node knows them by, and the spend of one by a signature of its
/// signing key.
///
/// Block 1 pays a receiving-address variant through its lock-script-hash
/// address, and a viewing-address variant. Block 2 spends the first UTXO
/// under the signing key's lock script, and pays the rest to another
/// viewing-address variant. Both are coinbase transactions, which need no
/// proof on RegTest; half of each one's total output goes to a time-locked
/// lock script no one can unlock, as the coinbase rules demand.
#[tokio::test(flavor = "multi_thread")]
async fn a_24_word_account_finds_its_utxos_in_regtest_blocks() {
    let (client, mut state) = start_node().await;
    let receiving = variant(KeyType::Generation, 0);
    let viewing = variant(KeyType::ViewingAddress, 0);
    let change = variant(KeyType::ViewingAddress, 1);

    // Block 1 pays the receiving-address and the first viewing-address
    // variant.
    let genesis = state.lock_guard().await.chain.tip().clone();
    let timestamp = Timestamp::now();
    let subsidy = Block::block_subsidy(genesis.header().height.next());
    let paid = NativeCurrencyAmount::coins(3);
    let (to_receiving, receiving_announcement) = pay(&receiving, paid);
    let (to_viewing, viewing_announcement) =
        pay(&viewing, subsidy.half().checked_sub(&paid).unwrap());
    let payment = TransactionDetails::new_with_coinbase(
        vec![
            to_receiving.clone(),
            to_viewing.clone(),
            burnt_and_locked(subsidy.half(), timestamp),
        ],
        subsidy,
        NativeCurrencyAmount::zero(),
        timestamp,
        genesis.mutator_set_accumulator_after().unwrap(),
        NETWORK,
    )
    .with_announcements([receiving_announcement, viewing_announcement]);
    client
        .set_coinbase_tx(Some(RpcPrimitiveWitness::from(
            &payment.primitive_witness(),
        )))
        .await
        .unwrap();
    let block_1 = mine_block(&mut state).await;

    let (seed_manager, public_keys) = account();
    let mut scanner = Scanner::ml_dsa(seed_manager, public_keys, 5);
    let chain = RpcChain {
        client: client.clone(),
    };
    let scanned = scanner.scan(&chain.block(block_1.hash()).await.unwrap(), &HashSet::new());
    // A transaction's outputs are shuffled, so their order is not the
    // payment's.
    let addition_records: HashSet<_> = scanned
        .found
        .iter()
        .map(|found| found.incoming.addition_record())
        .collect();
    assert_eq!(
        HashSet::from([to_receiving.addition_record(), to_viewing.addition_record()]),
        addition_records
    );
    assert_eq!(2, scanned.found.len());
    assert!(scanned.spent.is_empty());

    // The node knows each UTXO by its leaf: it restores the membership proof
    // of the absolute index set that the leaf gives.
    let restored = client
        .restore_membership_proof(
            scanned
                .found
                .iter()
                .map(FoundUtxo::absolute_index_set)
                .collect(),
        )
        .await
        .unwrap()
        .snapshot;
    assert_eq!(block_1.hash(), restored.synced_hash);
    let found = scanned.found;
    for (found, proof) in found.iter().zip(&restored.membership_proofs) {
        proof
            .clone()
            .extract_ms_membership_proof(
                found.aocl_leaf_index,
                found.incoming.sender_randomness,
                found.incoming.receiver_preimage,
            )
            .unwrap();
    }

    // Block 2 spends the receiving-address variant's UTXO, signed by the
    // signing key at index 0, and pays the rest to the second
    // viewing-address variant.
    let position = found
        .iter()
        .position(|found| found.incoming.addition_record() == to_receiving.addition_record())
        .unwrap();
    let spent = &found[position];
    let membership_proof = restored.membership_proofs[position]
        .clone()
        .extract_ms_membership_proof(
            spent.aocl_leaf_index,
            spent.incoming.sender_randomness,
            spent.incoming.receiver_preimage,
        )
        .unwrap();
    let lustrations = Announcement::lustration_announcements(
        block_1.header().pow.lustration_status().unwrap(),
        &[TransparentInput {
            utxo: spent.incoming.utxo.clone(),
            aocl_leaf_index: spent.aocl_leaf_index,
            sender_randomness: spent.incoming.sender_randomness,
            receiver_preimage: spent.incoming.receiver_preimage,
        }],
    );
    let signing_key = coin_type_node().signing_key(0, 0).unwrap();
    let timestamp = Timestamp::now();
    let subsidy = Block::block_subsidy(block_1.header().height.next());
    let total = subsidy + paid;
    let locked = total.half();
    let (to_change, change_announcement) = pay(&change, total.checked_sub(&locked).unwrap());

    // The kernel does not depend on the lock script's witness, so a signature
    // on any message stands in until the kernel is known.
    let stand_in = receiving
        .lock()
        .unlock(
            &signing_key.public_key(),
            &signing_key.sign(Digest::default()),
        )
        .unwrap();
    let spend = TransactionDetails::new(
        UnlockedUtxo::unlock(spent.incoming.utxo.clone(), stand_in, membership_proof),
        vec![to_change.clone(), burnt_and_locked(locked, timestamp)],
        NativeCurrencyAmount::zero(),
        Some(subsidy),
        timestamp,
        MutatorSetAccumulator::from(restored.synced_mutator_set),
        NETWORK,
    )
    .with_announcements(lustrations.into_iter().chain([change_announcement]));
    let mut witness = spend.primitive_witness();
    witness.lock_scripts_and_witnesses[0] = receiving
        .lock()
        .unlock(
            &signing_key.public_key(),
            &signing_key.sign(witness.kernel.mast_hash()),
        )
        .unwrap();
    witness.validate().await.unwrap();
    client
        .set_coinbase_tx(Some(RpcPrimitiveWitness::from(&witness)))
        .await
        .unwrap();
    let block_2 = mine_block(&mut state).await;
    assert_eq!(1, block_2.body().transaction_kernel.inputs.len());

    let tracked = found.iter().map(FoundUtxo::absolute_index_set).collect();
    let scanned = scanner.scan(&chain.block(block_2.hash()).await.unwrap(), &tracked);
    let addition_records: Vec<_> = scanned
        .found
        .iter()
        .map(|found| found.incoming.addition_record())
        .collect();
    assert_eq!(vec![to_change.addition_record()], addition_records);
    assert_eq!(vec![spent.absolute_index_set()], scanned.spent);
}
