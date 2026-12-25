//! A SOFuN order filled in a coinbase transaction, end to end, on RegTest,
//! and one cancelled.
//!
//! The tests place an order in a block by hand, and run the SOFuN plugin
//! against a node over JSON-RPC. The plugin finds the order, builds the
//! coinbase transaction that fills it, and hands that transaction to the
//! node, which mines it; its wallet picks up the composer's outputs. An order
//! cancelled through its lock script is closed in the plugin's book.

use std::future::poll_fn;
use std::future::ready;
use std::future::Future;

use neptune_cash::api::export::GlobalStateLock;
use neptune_consensus::block::Block;
use neptune_consensus::block::MINING_REWARD_TIME_LOCK_PERIOD;
use neptune_consensus::transaction::announcement::Announcement;
use neptune_consensus::transaction::primitive_witness::PrimitiveWitness;
use neptune_consensus::transaction::transparent_input::TransparentInput;
use neptune_consensus::transaction::utxo::Utxo;
use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;
use neptune_defi::plugin::Event;
use neptune_defi::plugin::Kind;
use neptune_defi::plugin::Notification;
use neptune_defi::standing_swap_order::order_book::OrderId;
use neptune_defi::standing_swap_order::sofun::plugin::Outcome;
use neptune_defi::standing_swap_order::sofun::plugin::PluginError;
use neptune_defi::standing_swap_order::sofun::plugin::SofunPlugin;
use neptune_defi::standing_swap_order::sofun::Sofun;
use neptune_defi::standing_swap_order::sofun::SofunParams;
use neptune_defi::standing_swap_order::sso_lock_script::Sha3HashLock;
use neptune_defi::standing_swap_order::StandingSwapOrder;
use neptune_defi::vault::Vault;
use neptune_defi::vault::VaultAnnouncement;
use neptune_mutator_set::commit;
use neptune_mutator_set::mutator_set_accumulator::MutatorSetAccumulator;
use neptune_primitives::timestamp::Timestamp;
use neptune_rpc_api::api::rpc::RpcApi;
use neptune_rpc_api::model::mining::RpcPrimitiveWitness;
use neptune_rpc_client::http::HttpClient;
use neptune_wallet::address::generation_address::GenerationSpendingKey;
use neptune_wallet::address::SpendingKey;
use neptune_wallet::transaction_details::TransactionDetails;
use neptune_wallet::transaction_output::TxOutput;
use neptune_wallet::unlocked_utxo::UnlockedUtxo;
use neptune_wallet::utxo_notification::UtxoNotificationMethod;
use num_traits::CheckedSub;
use num_traits::Zero;
use tasm_lib::prelude::Digest;
use tasm_lib::prelude::Tip5;

use common::mine_block;
use common::start_node;
use common::NETWORK;

mod common;

/// The key that receives the vNPT of the fills.
fn vnpt_key() -> GenerationSpendingKey {
    GenerationSpendingKey::derive_from_seed(Digest::default())
}

/// The address to which a fill pays the order's vNPT.
fn address() -> impl Future<Output = Result<String, String>> {
    ready(Ok(vnpt_key().to_address().to_bech32m(NETWORK).unwrap()))
}

/// An address that the plugin must not ask for, since there is no order to fill.
fn unasked() -> impl Future<Output = Result<String, String>> {
    poll_fn(|_| panic!("there is no order to fill"))
}

fn vnpt(amount: NativeCurrencyAmount) -> Utxo {
    Utxo::new(Digest::default(), vec![Vault::vnpt().token(amount)])
}

/// The primitive witness of a transaction that may have vNPT among its coins.
fn with_vnpt(details: &TransactionDetails) -> PrimitiveWitness {
    let vnpt = Vault::vnpt();
    details
        .primitive_witness_with(|type_script, kernel, inputs, outputs| {
            (type_script == vnpt.hash())
                .then(|| vnpt.type_script_and_witness(kernel, inputs, outputs))
        })
        .unwrap()
}

fn native_currency(amount: NativeCurrencyAmount, release_date: Option<Timestamp>) -> Utxo {
    let utxo = Utxo::new_native_currency(Digest::default(), amount);
    match release_date {
        Some(release_date) => utxo.with_time_lock(release_date),
        None => utxo,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_plugin_fills_a_sofun_order_in_a_coinbase_transaction() {
    let (client, mut state) = start_node().await;

    // The plugin starts at genesis, where there is no order to fill.
    let mut plugin = SofunPlugin::new(client.clone(), NETWORK, 10, Some(0.0))
        .await
        .unwrap();
    assert_eq!(
        Ok(Outcome::NoOrder),
        plugin.on_event(&Event::Lagged(0), unasked()).await
    );

    // Block 1 places the order.
    let offered = NativeCurrencyAmount::coins(10);
    let (order, block_1) = place_order(&client, &mut state, offered, rand::random()).await;
    let subsidy = Block::block_subsidy(block_1.header().height.next());

    // Told of block 1, the plugin finds the order and has the node fill it.
    let Ok(Outcome::Filling(order_id)) = plugin.on_event(&notified(&block_1), address()).await
    else {
        panic!("the plugin does not fill the order");
    };

    // Block 2 fills the order. It pays the reward at a point of the order's
    // grid, the composer's share, the subsidy less the reward, to the node's
    // wallet, and the offered vNPT to the address given for it.
    let balance_before = wallet_balance(&state).await;
    let block_2 = mine_block(&mut state).await;
    assert_eq!(
        Ok(Outcome::NoOrder),
        plugin.on_event(&notified(&block_2), address()).await
    );

    let closed_in = plugin.book().get(order_id).unwrap().closed_in;
    assert_eq!(Some(block_2.hash()), closed_in.map(|block| block.hash));
    let outputs = &block_2.body().transaction_kernel.outputs;
    let rewards_paid = order
        .rewards()
        .iter()
        .filter(|reward| outputs.contains(&reward.addition_record()))
        .count();
    assert_eq!(1, rewards_paid);
    let demanded = order.demanded_amount();
    assert_eq!(
        balance_before + subsidy.checked_sub(&demanded).unwrap(),
        wallet_balance(&state).await
    );
    let received =
        SpendingKey::from(vnpt_key()).scan_for_announced_utxos(&block_2.body().transaction_kernel);
    let received: Vec<_> = received.iter().map(|found| found.utxo.coins()).collect();
    assert_eq!(vec![&[Vault::vnpt().token(offered)]], received);
}

/// Without an address for the vNPT the plugin sets no fill, and takes back the
/// one it had set, so the node composes its own coinbase transaction. It fills
/// the order once there is an address.
#[tokio::test(flavor = "multi_thread")]
async fn no_order_is_filled_without_an_address_for_the_vnpt() {
    let (client, mut state) = start_node().await;
    let mut plugin = SofunPlugin::new(client.clone(), NETWORK, 10, Some(0.0))
        .await
        .unwrap();
    plugin.on_event(&Event::Lagged(0), unasked()).await.unwrap();
    let offered = NativeCurrencyAmount::coins(10);
    let (order, block_1) = place_order(&client, &mut state, offered, rand::random()).await;
    let outcome = plugin.on_event(&notified(&block_1), address()).await;
    assert!(matches!(outcome, Ok(Outcome::Filling(_))), "{outcome:?}");

    for no_address in [Err("no answer".to_owned()), Ok("not an address".to_owned())] {
        let outcome = plugin.on_event(&Event::Lagged(0), ready(no_address)).await;
        assert!(
            matches!(outcome, Err(PluginError::NoAddress(_))),
            "{outcome:?}"
        );
    }
    let is_filled = |block: &Block| {
        let outputs = &block.body().transaction_kernel.outputs;
        order
            .rewards()
            .iter()
            .any(|reward| outputs.contains(&reward.addition_record()))
    };
    let block_2 = mine_block(&mut state).await;
    assert!(!is_filled(&block_2));

    let outcome = plugin.on_event(&notified(&block_2), address()).await;
    assert!(matches!(outcome, Ok(Outcome::Filling(_))), "{outcome:?}");
    assert!(is_filled(&mine_block(&mut state).await));
}

/// The plugin fills an order that offers exactly the least fraction of what it
/// demands, and none that offers one nau less. Without a least fraction it fills
/// no order.
#[tokio::test(flavor = "multi_thread")]
async fn only_an_order_that_offers_enough_is_filled() {
    let (client, mut state) = start_node().await;
    let new_plugin = |min_offer| SofunPlugin::new(client.clone(), NETWORK, 10, min_offer);
    // No `f64` is exactly 0.7, nor is one exactly the amount demanded.
    let mut choosy = new_plugin(Some(0.7)).await.unwrap();
    let mut off = new_plugin(None).await.unwrap();
    for plugin in [&mut choosy, &mut off] {
        plugin.on_event(&Event::Lagged(0), unasked()).await.unwrap();
    }

    let demanded = Block::generation_subsidy(0).half();
    let enough = NativeCurrencyAmount::from_nau(demanded.to_nau() / 10 * 7);
    let too_little = enough
        .checked_sub(&NativeCurrencyAmount::from_nau(1))
        .unwrap();

    let (_, block_1) = place_order(&client, &mut state, too_little, rand::random()).await;
    for plugin in [&mut choosy, &mut off] {
        assert_eq!(
            Ok(Outcome::NoOrder),
            plugin.on_event(&notified(&block_1), unasked()).await
        );
        assert_eq!(1, plugin.book().len());
    }

    let (order, block_2) = place_order(&client, &mut state, enough, rand::random()).await;
    assert_eq!(demanded, order.demanded_amount());
    assert_eq!(
        Ok(Outcome::NoOrder),
        off.on_event(&notified(&block_2), unasked()).await
    );
    let outcome = choosy.on_event(&notified(&block_2), address()).await;
    let Ok(Outcome::Filling(id)) = outcome else {
        panic!("the plugin does not fill the order: {outcome:?}");
    };
    assert_eq!(
        enough,
        choosy.book().get(id).unwrap().order.offered_amount()
    );
}

/// Have the node mine a block that places a SOFuN order offering `offered`,
/// cancelled by a secret whose post-image is `cancel_post_image`, and return
/// the order and the block.
///
/// The block's coinbase transaction deposits the offered amount into a vault,
/// pays the vNPT for it into the order UTXO, and announces both. The rest of
/// the subsidy goes to a lock script no one can unlock; half of the subsidy is
/// time-locked, as the coinbase rules demand.
async fn place_order(
    client: &HttpClient,
    state: &mut GlobalStateLock,
    offered: NativeCurrencyAmount,
    cancel_post_image: Digest,
) -> (StandingSwapOrder<Sofun>, Block) {
    let tip = state.lock_guard().await.chain.tip().clone();
    let placed_at = Timestamp::now();
    let order = StandingSwapOrder::<Sofun>::new(
        offered,
        SofunParams {
            d_zero: placed_at + MINING_REWARD_TIME_LOCK_PERIOD + Timestamp::days(1),
            epoch: 0,
        },
        rand::random(),
        cancel_post_image,
        rand::random(),
        rand::random(),
    )
    .unwrap();
    let order_utxo = order.order_utxo();
    let vault = VaultAnnouncement {
        sender_randomness: rand::random(),
        receiver_preimage: rand::random(),
        utxo: Vault::vnpt().vault_utxo(offered),
    };
    let subsidy = Block::block_subsidy(tip.header().height.next());
    let placement = TransactionDetails::new_with_coinbase(
        vec![
            TxOutput::new(
                order_utxo.utxo.clone(),
                order_utxo.sender_randomness,
                order_utxo.receiver_digest,
                UtxoNotificationMethod::None,
                false,
                false,
            ),
            TxOutput::new(
                vault.utxo.clone(),
                vault.sender_randomness,
                vault.receiver_preimage.hash(),
                UtxoNotificationMethod::None,
                false,
                false,
            ),
            TxOutput::no_notification_as_change(
                native_currency(
                    subsidy.half(),
                    Some(placed_at + MINING_REWARD_TIME_LOCK_PERIOD),
                ),
                rand::random(),
                rand::random(),
            ),
            TxOutput::no_notification_as_change(
                native_currency(subsidy.half().checked_sub(&offered).unwrap(), None),
                rand::random(),
                rand::random(),
            ),
        ],
        subsidy,
        NativeCurrencyAmount::coins(0),
        placed_at,
        tip.mutator_set_accumulator_after().unwrap(),
        NETWORK,
    )
    .with_announcements([order.announce(&Sofun::asset_pair()), vault.announcement()]);
    let placement = RpcPrimitiveWitness::from(&with_vnpt(&placement));
    client.set_coinbase_tx(Some(placement)).await.unwrap();
    let block = mine_block(state).await;

    (order, block)
}

fn notified(block: &Block) -> Event {
    Event::Notification(Notification {
        kind: Kind::Block,
        id: block.hash(),
    })
}

/// The proposer cancels an order the plugin is about to fill. The node mines
/// the cancel, which spends the order UTXO through the cancel path of its lock
/// script with the hash-lock secret, and the plugin closes the order and fills
/// nothing.
///
/// A cancel is an ordinary transaction. Here it is a coinbase transaction,
/// which RegTest allows to have inputs, so that the node proves it.
#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_order_is_closed_and_not_filled() {
    let (client, mut state) = start_node().await;
    let mut plugin = SofunPlugin::new(client.clone(), NETWORK, 10, Some(0.0))
        .await
        .unwrap();
    plugin.on_event(&Event::Lagged(0), unasked()).await.unwrap();

    let secret: [u8; 32] = rand::random();
    let cancel_post_image = Sha3HashLock::from_secret(&secret).post_image;
    let offered = NativeCurrencyAmount::coins(10);
    let (order, block_1) = place_order(&client, &mut state, offered, cancel_post_image).await;
    let Ok(Outcome::Filling(order_id)) = plugin.on_event(&notified(&block_1), address()).await
    else {
        panic!("the plugin does not fill the order");
    };

    // The cancel replaces the fill the plugin set.
    let refund = vnpt(offered);
    let refund_sender_randomness: Digest = rand::random();
    let refund_receiver_digest: Digest = rand::random();
    let cancel = cancel_order(
        &client,
        &order,
        order_id,
        &block_1,
        &secret,
        TxOutput::no_notification_as_change(
            refund.clone(),
            refund_sender_randomness,
            refund_receiver_digest,
        ),
    )
    .await;
    client
        .set_coinbase_tx(Some(RpcPrimitiveWitness::from(&cancel)))
        .await
        .unwrap();

    let block_2 = mine_block(&mut state).await;
    assert_eq!(
        Ok(Outcome::NoOrder),
        plugin.on_event(&notified(&block_2), address()).await
    );

    let closed_in = plugin.book().get(order_id).unwrap().closed_in;
    assert_eq!(Some(block_2.hash()), closed_in.map(|block| block.hash));
    let outputs = &block_2.body().transaction_kernel.outputs;
    let refund = commit(
        Tip5::hash(&refund),
        refund_sender_randomness,
        refund_receiver_digest,
    );
    assert!(outputs.contains(&refund));
    assert!(order
        .rewards()
        .iter()
        .all(|reward| !outputs.contains(&reward.addition_record())));
}

/// The primitive witness of a coinbase transaction for the block after
/// `parent` that spends `order`, whose ID is `order_id`, through the cancel
/// path of its lock script with `secret`, and pays `refund`.
///
/// The rest of its total output, the subsidy, goes to a lock script no one can
/// unlock, with half of the total output time-locked, as the coinbase rules
/// demand.
async fn cancel_order(
    client: &HttpClient,
    order: &StandingSwapOrder<Sofun>,
    order_id: OrderId,
    parent: &Block,
    secret: &[u8; 32],
    refund: TxOutput,
) -> PrimitiveWitness {
    let snapshot = client
        .restore_membership_proof(vec![order.absolute_index_set(order_id)])
        .await
        .unwrap()
        .snapshot;
    assert_eq!(parent.hash(), snapshot.synced_hash);
    let membership_proof = snapshot.membership_proofs[0]
        .clone()
        .extract_ms_membership_proof(
            order_id.0,
            order.offered_sender_randomness(),
            order.offered_receiver_preimage(),
        )
        .unwrap();

    let order_utxo = order.order_utxo();
    let lustrations = Announcement::lustration_announcements(
        parent.header().pow.lustration_status().unwrap(),
        &[TransparentInput {
            utxo: order_utxo.utxo.clone(),
            aocl_leaf_index: order_id.0,
            sender_randomness: order.offered_sender_randomness(),
            receiver_preimage: order.offered_receiver_preimage(),
        }],
    );

    let timestamp = parent.header().timestamp + NETWORK.minimum_block_time();
    let subsidy = Block::block_subsidy(parent.header().height.next());
    let locked = subsidy.half();
    let liquid = subsidy.checked_sub(&locked).unwrap();
    let details = TransactionDetails::new(
        UnlockedUtxo::unlock(
            order_utxo.utxo,
            order.lock_script().cancel(secret),
            membership_proof,
        ),
        vec![
            refund,
            TxOutput::no_notification_as_change(
                native_currency(locked, Some(timestamp + MINING_REWARD_TIME_LOCK_PERIOD)),
                rand::random(),
                rand::random(),
            ),
            TxOutput::no_notification_as_change(
                native_currency(liquid, None),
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

    let witness = with_vnpt(&details);
    witness.validate().await.unwrap();
    witness
}

/// A fill already mined stays set on the node until the plugin hears of the
/// block, and the node then composes its own coinbase transaction rather than
/// a block that spends the order twice.
#[tokio::test(flavor = "multi_thread")]
async fn a_fill_already_mined_is_not_used_again() {
    let (client, mut state) = start_node().await;
    let mut plugin = SofunPlugin::new(client.clone(), NETWORK, 10, Some(0.0))
        .await
        .unwrap();
    plugin.on_event(&Event::Lagged(0), unasked()).await.unwrap();
    let (order, block_1) = place_order(
        &client,
        &mut state,
        NativeCurrencyAmount::coins(10),
        rand::random(),
    )
    .await;
    assert!(matches!(
        plugin.on_event(&notified(&block_1), address()).await,
        Ok(Outcome::Filling(_))
    ));

    let block_2 = mine_block(&mut state).await;
    let block_3 = mine_block(&mut state).await;

    let paid = |block: &Block| {
        let outputs = &block.body().transaction_kernel.outputs;
        order
            .rewards()
            .iter()
            .filter(|reward| outputs.contains(&reward.addition_record()))
            .count()
    };
    assert_eq!(1, paid(&block_2));
    assert_eq!(0, paid(&block_3));
    assert_eq!(
        Ok(Outcome::NoOrder),
        plugin.on_event(&Event::Lagged(0), unasked()).await
    );
}

/// A notification of a block the node does not know, which any local process
/// can send, is an error that leaves the book as it was, and the plugin goes
/// on with the next real one.
#[tokio::test(flavor = "multi_thread")]
async fn a_spoofed_notification_changes_nothing() {
    let (client, mut state) = start_node().await;
    let mut plugin = SofunPlugin::new(client.clone(), NETWORK, 10, Some(0.0))
        .await
        .unwrap();
    plugin.on_event(&Event::Lagged(0), unasked()).await.unwrap();
    let (_, block_1) = place_order(
        &client,
        &mut state,
        NativeCurrencyAmount::coins(10),
        rand::random(),
    )
    .await;
    plugin
        .on_event(&notified(&block_1), address())
        .await
        .unwrap();
    let open_before = plugin.book().open_orders().count();

    let spoofed = Event::Notification(Notification {
        kind: Kind::Block,
        id: rand::random(),
    });
    assert!(plugin.on_event(&spoofed, unasked()).await.is_err());
    assert_eq!(open_before, plugin.book().open_orders().count());
    assert_eq!(
        Some(block_1.hash()),
        plugin.book().tip().map(|tip| tip.hash)
    );

    let block_2 = mine_block(&mut state).await;
    assert_eq!(
        Ok(Outcome::NoOrder),
        plugin.on_event(&notified(&block_2), address()).await
    );
}

/// A plugin that missed more blocks than its driver remembers starts its book
/// over at the tip rather than stopping.
#[tokio::test(flavor = "multi_thread")]
async fn a_plugin_that_missed_too_much_starts_over() {
    let (client, mut state) = start_node().await;
    let depth = 2;
    let mut plugin = SofunPlugin::new(client.clone(), NETWORK, depth, Some(0.0))
        .await
        .unwrap();
    plugin.on_event(&Event::Lagged(0), unasked()).await.unwrap();

    let mut tip = None;
    for _ in 0..=depth {
        tip = Some(mine_block(&mut state).await);
    }
    assert_eq!(
        Ok(Outcome::NoOrder),
        plugin.on_event(&Event::Lagged(0), unasked()).await
    );
    assert_eq!(
        tip.map(|block| block.hash()),
        plugin.book().tip().map(|tip| tip.hash)
    );
}

/// The node wallet's confirmed balance at its tip, time-locked coins included.
async fn wallet_balance(state: &GlobalStateLock) -> NativeCurrencyAmount {
    let state = state.lock_guard().await;
    let height = state.chain.tip().header().height;
    state
        .get_wallet_status_for_tip()
        .await
        .confirmed_total_balance(height)
}
