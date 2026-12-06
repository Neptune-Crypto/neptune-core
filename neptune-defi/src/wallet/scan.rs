//! Finding the wallet's UTXOs, and their spends, in the blocks the driver
//! applies.
//!
//! The scanner finds what `neptune-core`'s wallet finds when it recovers from
//! a phrase: UTXOs announced to its keys, the guesser's UTXOs of blocks one of
//! its keys guessed, and, given the guesser fraction, the composer's UTXOs of
//! blocks it composed. It calls `neptune-wallet`'s scanning functions, which
//! `neptune-core`'s wallet calls too.

use std::collections::HashMap;
use std::collections::HashSet;

use neptune_mutator_set::addition_record::AdditionRecord;
use neptune_mutator_set::removal_record::absolute_index_set::AbsoluteIndexSet;
use neptune_wallet::address::KeyType;
use neptune_wallet::address::SpendingKey;
use neptune_wallet::incoming_utxo::IncomingUtxo;
use neptune_wallet::scan;
use tasm_lib::prelude::Tip5;

use super::keys::SeedManager;
use crate::chain::ObservedBlock;

/// The key types whose keys the scanner derives, those `neptune-core`'s
/// wallet scans with.
const KEY_TYPES: [KeyType; 4] = [
    KeyType::Generation,
    KeyType::Symmetric,
    KeyType::EcHybrid,
    KeyType::ViewingAddress,
];

/// A UTXO of the wallet's, and the AOCL leaf it became.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FoundUtxo {
    pub incoming: IncomingUtxo,
    pub aocl_leaf_index: u64,
}

impl FoundUtxo {
    /// The absolute index set that the UTXO's spend reveals.
    pub fn absolute_index_set(&self) -> AbsoluteIndexSet {
        AbsoluteIndexSet::compute(
            Tip5::hash(&self.incoming.utxo),
            self.incoming.sender_randomness,
            self.incoming.receiver_preimage,
            self.aocl_leaf_index,
        )
    }
}

/// What a block changes for the wallet.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScannedBlock {
    /// The wallet's UTXOs that the block created, in the order of their
    /// leafs.
    pub found: Vec<FoundUtxo>,

    /// The absolute index sets of the tracked UTXOs that the block spent.
    pub spent: Vec<AbsoluteIndexSet>,
}

/// Finds the wallet's UTXOs, and their spends, block by block.
///
/// Of every key type it scans with the keys up to the highest index at which
/// a UTXO was found, and `num_future_keys` more, as `neptune-core`'s recovery
/// does.
#[derive(Debug)]
pub struct Scanner {
    seed_manager: SeedManager,
    num_future_keys: u64,
    guesser_fraction: Option<f64>,

    /// Per key type, the number of indices at which a UTXO may have been
    /// found: one more than the highest such index, or 0.
    used: HashMap<KeyType, u64>,

    /// The keys derived so far, with their types and indices.
    keys: Vec<(KeyType, u64, SpendingKey)>,
}

impl Scanner {
    /// A scanner of the keys of `seed_manager`, which looks `num_future_keys`
    /// indices ahead and, if `guesser_fraction` is given, finds the composer's
    /// UTXOs of the blocks composed with that fraction.
    pub fn new(
        seed_manager: SeedManager,
        num_future_keys: u64,
        guesser_fraction: Option<f64>,
    ) -> Self {
        let mut scanner = Self {
            seed_manager,
            num_future_keys,
            guesser_fraction,
            used: HashMap::new(),
            keys: vec![],
        };
        scanner.derive_keys();
        scanner
    }

    /// Derive the keys that come into the window.
    fn derive_keys(&mut self) {
        for key_type in KEY_TYPES {
            let end = self.used.get(&key_type).copied().unwrap_or(0) + self.num_future_keys;
            let start = self
                .keys
                .iter()
                .filter(|(derived_type, _, _)| *derived_type == key_type)
                .count() as u64;
            for index in start..end {
                if let Some(key) = self.seed_manager.spending_key(key_type, index) {
                    self.keys.push((key_type, index, key));
                }
            }
        }
    }

    /// The wallet's UTXOs that `block` creates, and those among `tracked`
    /// that it spends.
    ///
    /// A UTXO found at a key's index widens the window of that key type.
    pub fn scan(
        &mut self,
        block: &ObservedBlock,
        tracked: &HashSet<AbsoluteIndexSet>,
    ) -> ScannedBlock {
        let announced = scan::utxos_announced_to_indexed_keys(
            &block.announcements,
            &block.outputs,
            self.keys.iter().cloned(),
        );
        for (key_type, index, _) in &announced {
            let used = self.used.entry(*key_type).or_default();
            *used = (*used).max(index + 1);
        }
        let guessed = scan::guesser_fee_utxos(
            &block.guesser_receiver_data,
            block.id.hash,
            block.guesser_utxos.clone(),
            self.keys.iter().map(|(_, _, key)| key.clone()),
        );
        let composed = self
            .guesser_fraction
            .and_then(|fraction| {
                self.seed_manager
                    .composer_parameters(block.id.height, fraction)
            })
            .map(|parameters| {
                scan::composer_reward_utxos(
                    block.id.height,
                    block.timestamp,
                    &block.outputs,
                    &parameters,
                )
            })
            .unwrap_or_default();
        self.derive_keys();

        // As in `neptune-core`'s wallet, a UTXO whose type scripts' states
        // are invalid is not the wallet's, and every leaf whose addition
        // record is that of a UTXO found is one.
        let incoming: HashMap<AdditionRecord, IncomingUtxo> = announced
            .into_iter()
            .map(|(_, _, incoming)| incoming)
            .chain(guessed)
            .chain(composed)
            .filter(|incoming| incoming.utxo.all_type_script_states_are_valid())
            .map(|incoming| (incoming.addition_record(), incoming))
            .collect();
        let leafs = (block.first_leaf_index..)
            .zip(&block.outputs)
            .map(|(leaf, addition_record)| (leaf, *addition_record))
            .chain(
                block
                    .guesser_outputs()
                    .map(|(leaf, addition_record, _)| (leaf, addition_record)),
            );
        let found = leafs
            .filter_map(|(aocl_leaf_index, addition_record)| {
                incoming.get(&addition_record).map(|incoming| FoundUtxo {
                    incoming: incoming.clone(),
                    aocl_leaf_index,
                })
            })
            .collect();

        let spent = block
            .spent
            .iter()
            .filter(|index_set| tracked.contains(index_set))
            .copied()
            .collect();

        ScannedBlock { found, spent }
    }
}
