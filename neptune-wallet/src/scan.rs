//! Finding a wallet's UTXOs in blocks and transactions.
//!
//! Every function here takes keys, or [`ComposerParameters`], and no
//! [`WalletEntropy`](crate::wallet_entropy::WalletEntropy) and no storage, so
//! that any wallet that derives the keys can call it, whatever its secret and
//! wherever it keeps its UTXOs.

use itertools::Itertools;
use neptune_consensus::block::guesser_receiver_data::GuesserReceiverData;
use neptune_consensus::block::Block;
use neptune_consensus::transaction::announcement::Announcement;
use neptune_consensus::transaction::utxo::Utxo;
use neptune_mutator_set::addition_record::AdditionRecord;
use neptune_primitives::block_height::BlockHeight;
use neptune_primitives::timestamp::Timestamp;
use tasm_lib::prelude::Digest;
use tracing::info;
use tracing::warn;

use crate::address::KeyType;
use crate::address::SpendingKey;
use crate::composer_parameters::ComposerParameters;
use crate::incoming_utxo::IncomingUtxo;

/// Whether the announced UTXO is among the transaction's outputs, warning if it
/// is not.
fn is_output(incoming_utxo: &IncomingUtxo, outputs: &[AdditionRecord]) -> bool {
    let is_output = outputs.contains(&incoming_utxo.addition_record());
    if !is_output {
        warn!(
            "Transaction does not contain announced UTXO encrypted to own receiving address. \
            Announced UTXO was: {:#?}",
            incoming_utxo.utxo
        );
    }
    is_output
}

/// The UTXOs announced to any of `keys` whose addition records are among
/// `outputs`.
///
/// An announcement does not create a UTXO, so an announced UTXO whose addition
/// record is not among the transaction's outputs is dropped, with a warning.
/// Each announcement is matched against the keys in a single lookup, so the
/// cost is `O(keys + announcements)`.
pub fn utxos_announced_to_keys(
    announcements: &[Announcement],
    outputs: &[AdditionRecord],
    keys: impl IntoIterator<Item = SpendingKey>,
) -> Vec<IncomingUtxo> {
    SpendingKey::scan_announcements_for_keys(announcements, keys)
        .into_iter()
        .filter(|incoming_utxo| is_output(incoming_utxo, outputs))
        .collect()
}

/// The UTXOs announced to any of `keys` whose addition records are among
/// `outputs`, each with the key type and derivation index of the key it was
/// announced to.
///
/// A wallet that scans keys beyond its derivation counter learns from the
/// indices how far to advance the counter.
pub fn utxos_announced_to_indexed_keys(
    announcements: &[Announcement],
    outputs: &[AdditionRecord],
    keys: impl IntoIterator<Item = (KeyType, u64, SpendingKey)>,
) -> Vec<(KeyType, u64, IncomingUtxo)> {
    let keys = keys.into_iter().map(|(key_type, derivation_index, key)| {
        let lock_script_hash = key.lock_script_hash();
        (key_type, derivation_index, key, lock_script_hash)
    });

    utxos_announced_to_locked_keys(announcements, outputs, keys)
}

/// The UTXOs announced to any of `keys` and locked by the lock script hash
/// given with that key, whose addition records are among `outputs`, each with
/// the key type and derivation index of the key it was announced to.
///
/// A key whose UTXOs another lock script guards than its own, such as the
/// ML-DSA variant of a key, finds its UTXOs here with that lock script's hash.
pub fn utxos_announced_to_locked_keys(
    announcements: &[Announcement],
    outputs: &[AdditionRecord],
    keys: impl IntoIterator<Item = (KeyType, u64, SpendingKey, Digest)>,
) -> Vec<(KeyType, u64, IncomingUtxo)> {
    let keys = keys
        .into_iter()
        .map(|(key_type, derivation_index, key, lock_script_hash)| {
            (key, lock_script_hash, (key_type, derivation_index))
        });

    SpendingKey::scan_announcements_for_locked_keys(announcements, keys)
        .into_iter()
        .filter(|(_, incoming_utxo)| is_output(incoming_utxo, outputs))
        .map(|((key_type, derivation_index), incoming_utxo)| {
            (key_type, derivation_index, incoming_utxo)
        })
        .collect()
}

/// The guesser-fee UTXOs `guesser_utxos` of the block with hash `block_hash`
/// whose guesser is `guesser_receiver_data`, if one of `keys` guessed it, and
/// none otherwise.
///
/// A block's guesser fee is locked to the address the guesser chose. That is
/// the dedicated guesser-fee key by default, but it is any key of the wallet
/// when a custom mining address is configured, so every given key is checked.
pub fn guesser_fee_utxos(
    guesser_receiver_data: &GuesserReceiverData,
    block_hash: Digest,
    guesser_utxos: Vec<Utxo>,
    keys: impl IntoIterator<Item = SpendingKey>,
) -> Vec<IncomingUtxo> {
    let Some(guessing_key) = keys
        .into_iter()
        .find(|key| key.guesser_receiver_data() == *guesser_receiver_data)
    else {
        return vec![];
    };

    let receiver_preimage = guessing_key.privacy_preimage();
    guesser_utxos
        .into_iter()
        .map(|utxo| IncomingUtxo {
            utxo,
            sender_randomness: block_hash,
            receiver_preimage,
            is_guesser_fee: true,
        })
        .collect_vec()
}

/// The composer-reward UTXOs among `outputs`, the outputs of the block at
/// `height` with timestamp `timestamp`, if it was composed with
/// `composer_parameters`, and none otherwise.
///
/// Composer rewards carry no announcement. They are found by computing the
/// composer's outputs again from `composer_parameters`, and keeping those
/// whose addition records are among the block's outputs. Parameters without a
/// receiver preimage find nothing, since the wallet could not spend what they
/// produce.
pub fn composer_reward_utxos(
    height: BlockHeight,
    timestamp: Timestamp,
    outputs: &[AdditionRecord],
    composer_parameters: &ComposerParameters,
) -> Vec<IncomingUtxo> {
    let Some(receiver_preimage) = composer_parameters.maybe_receiver_preimage() else {
        return vec![];
    };

    let coinbase_amount = Block::block_subsidy(height);
    composer_parameters
        .tx_outputs(coinbase_amount, timestamp)
        .iter()
        .map(|composer_output| IncomingUtxo {
            utxo: composer_output.utxo(),
            sender_randomness: composer_output.sender_randomness(),
            receiver_preimage,
            is_guesser_fee: false,
        })
        .filter(|incoming_utxo| outputs.contains(&incoming_utxo.addition_record()))
        .inspect(|incoming_utxo| {
            info!(
                "Found composer fee UTXO worth {}; timelocked? {}",
                incoming_utxo
                    .utxo
                    .get_native_currency_amount()
                    .display_n_decimals(8),
                incoming_utxo.utxo.release_date().is_some()
            );
        })
        .collect()
}
