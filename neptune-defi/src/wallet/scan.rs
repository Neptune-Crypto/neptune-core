//! Finding the wallet's UTXOs, and their spends, in the blocks the driver
//! applies.
//!
//! For an 18-word phrase, the scanner finds what `neptune-core`'s wallet finds
//! when it recovers from the phrase: UTXOs announced to its keys, the
//! guesser's UTXOs of blocks one of its keys guessed, and, given the guesser
//! fraction, the composer's UTXOs of blocks it composed. For an account of a
//! 24-word phrase, it finds the UTXOs announced to the ML-DSA variants of its
//! receiving-address and viewing-address keys, locked by their signing keys'
//! lock scripts. It calls `neptune-wallet`'s scanning functions, which
//! `neptune-core`'s wallet calls too.

use std::collections::HashMap;
use std::collections::HashSet;

use neptune_consensus::block::Block;
use neptune_consensus::transaction::announcement::Announcement;
use neptune_consensus::transaction::utxo::Utxo;
use neptune_consensus::type_scripts::known_type_scripts::is_known_type_script;
use neptune_mutator_set::addition_record::AdditionRecord;
use neptune_mutator_set::removal_record::absolute_index_set::AbsoluteIndexSet;
use neptune_primitives::network::Network;
use neptune_wallet::address::KeyType;
use neptune_wallet::address::SpendingKey;
use neptune_wallet::incoming_utxo::IncomingUtxo;
use neptune_wallet::scan;
use tasm_lib::prelude::Digest;
use tasm_lib::prelude::Tip5;

use super::keys::SeedManager;
use super::signing::MlDsaKey;
use super::signing::PublicKey;
use crate::chain::ObservedBlock;

/// The key types whose keys the scanner derives for an 18-word phrase, those
/// `neptune-core`'s wallet scans with.
const KEY_TYPES: [KeyType; 4] = [
    KeyType::Generation,
    KeyType::Symmetric,
    KeyType::EcHybrid,
    KeyType::ViewingAddress,
];

/// The key types whose ML-DSA variants the scanner derives for an account of
/// a 24-word phrase, the only ones such an account has.
const ML_DSA_KEY_TYPES: [KeyType; 2] = [KeyType::Generation, KeyType::ViewingAddress];

/// The number of generation keys, from index 0, that may have received a
/// premine UTXO, as in `neptune-core`'s wallet.
const NUM_PREMINE_KEYS: u64 = 10;

/// Every network, in the order of their IDs.
fn networks() -> impl Iterator<Item = Network> {
    [Network::Main, Network::TestnetMock, Network::RegTest]
        .into_iter()
        .chain((0..=u8::MAX).map(Network::Testnet))
}

/// The public key of an account's signing key at an index.
pub type PublicKeys = Box<dyn Fn(u64) -> PublicKey + Send + Sync>;

/// Whether the coins of `utxo` of type scripts that `neptune-core` knows have
/// valid states.
pub(super) fn known_coins_are_valid(utxo: &Utxo) -> bool {
    with_known_coins(utxo).all_type_script_states_are_valid()
}

/// `utxo` with only its coins of type scripts that `neptune-core` knows.
pub(super) fn with_known_coins(utxo: &Utxo) -> Utxo {
    let known = utxo
        .coins()
        .iter()
        .filter(|coin| is_known_type_script(coin.type_script_hash))
        .cloned()
        .collect();
    Utxo::new(utxo.lock_script_hash(), known)
}

/// The key that receives a transaction's change.
#[derive(Debug, Clone)]
pub enum ChangeKey {
    /// A key of a type `neptune-core` knows, for an 18-word phrase.
    Key(SpendingKey),

    /// The ML-DSA variant of a key, for an account of a 24-word phrase.
    MlDsa(MlDsaKey),
}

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
pub struct Scanner {
    seed_manager: SeedManager,
    num_future_keys: u64,
    guesser_fraction: Option<f64>,

    /// For an account of a 24-word phrase, the public keys of its signing
    /// keys; the key at an index is the ML-DSA variant under the signing key
    /// at that index.
    public_keys: Option<PublicKeys>,

    /// Per key type, the number of indices at which a UTXO may have been
    /// found: one more than the highest such index, or 0.
    used: HashMap<KeyType, u64>,

    /// The keys derived so far, with their types and indices, each with the
    /// lock script hash of the UTXOs it receives.
    keys: Vec<(KeyType, u64, SpendingKey, Digest)>,

    /// The lock script hash of the signing key at each index, for an account
    /// of a 24-word phrase. Hashing the program is the costly part of
    /// deriving a key, and the receiving-address and viewing-address keys at
    /// an index share it.
    lock_script_hashes: HashMap<u64, Digest>,
}

impl std::fmt::Debug for Scanner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Scanner")
            .field("num_future_keys", &self.num_future_keys)
            .field("guesser_fraction", &self.guesser_fraction)
            .field("ml_dsa", &self.public_keys.is_some())
            .field("used", &self.used)
            .finish_non_exhaustive()
    }
}

impl Scanner {
    /// A scanner of the keys of `seed_manager`, those of an 18-word phrase,
    /// which looks `num_future_keys` indices ahead and, if `guesser_fraction`
    /// is given, finds the composer's UTXOs of the blocks composed with that
    /// fraction.
    pub fn new(
        seed_manager: SeedManager,
        num_future_keys: u64,
        guesser_fraction: Option<f64>,
    ) -> Self {
        Self::with_public_keys(seed_manager, num_future_keys, guesser_fraction, None)
    }

    /// A scanner of the ML-DSA variants of the keys of `seed_manager`, those
    /// of an account of a 24-word phrase, under the signing keys whose public
    /// keys `public_keys` gives, which looks `num_future_keys` indices ahead.
    ///
    /// Such an account composes no block, so the scanner looks for no
    /// composer's UTXOs. It looks for no guesser's either: a guesser names
    /// the lock script hash of its reward in the block, and a node is told
    /// whom to reward by an address of its own kind, which a variant has not.
    pub fn ml_dsa(
        seed_manager: SeedManager,
        public_keys: PublicKeys,
        num_future_keys: u64,
    ) -> Self {
        Self::with_public_keys(seed_manager, num_future_keys, None, Some(public_keys))
    }

    fn with_public_keys(
        seed_manager: SeedManager,
        num_future_keys: u64,
        guesser_fraction: Option<f64>,
        public_keys: Option<PublicKeys>,
    ) -> Self {
        let mut scanner = Self {
            seed_manager,
            num_future_keys,
            guesser_fraction,
            public_keys,
            used: HashMap::new(),
            keys: vec![],
            lock_script_hashes: HashMap::new(),
        };
        scanner.derive_keys();
        scanner
    }

    /// The source of the account's keys, except its signing keys.
    pub fn seed_manager(&self) -> &SeedManager {
        &self.seed_manager
    }

    /// Per key type, one more than the highest index at which a UTXO was
    /// found, for the key types at which one was.
    pub fn used(&self) -> &HashMap<KeyType, u64> {
        &self.used
    }

    /// Continue from `used`, as [`Scanner::used`] gave it before a restart.
    pub fn resume(&mut self, used: HashMap<KeyType, u64>) {
        self.used = used;
        self.derive_keys();
    }

    /// Whether the scanner scans the ML-DSA variants of an account of a
    /// 24-word phrase.
    pub fn is_ml_dsa(&self) -> bool {
        self.public_keys.is_some()
    }

    /// The type and index of the key under whose lock script the UTXOs with
    /// lock script hash `lock_script_hash` are, and the key, if the scanner
    /// derived it.
    pub fn key_for(&self, lock_script_hash: Digest) -> Option<(KeyType, u64, &SpendingKey)> {
        self.keys
            .iter()
            .find(|(.., hash)| *hash == lock_script_hash)
            .map(|(key_type, index, key, _)| (*key_type, *index, key))
    }

    /// The key that receives change: the viewing-address key at the first
    /// index at which no UTXO was found, or its ML-DSA variant for an account
    /// of a 24-word phrase.
    // ponytail: two transactions built before either is confirmed share a
    // change key, which links them. Count the keys handed out in the state
    // file if that privacy matters.
    pub fn change_key(&self) -> ChangeKey {
        let index = self
            .used
            .get(&KeyType::ViewingAddress)
            .copied()
            .unwrap_or(0);
        match &self.public_keys {
            None => ChangeKey::Key(
                self.seed_manager
                    .spending_key(KeyType::ViewingAddress, index)
                    .expect("the seed manager derives viewing-address keys"),
            ),
            Some(public_keys) => ChangeKey::MlDsa(self.seed_manager.ml_dsa_key(
                KeyType::ViewingAddress,
                index,
                &public_keys(index),
            )),
        }
    }

    /// The address that receives payments from others, encoded for `network`:
    /// that of the receiving-address key at the first index at which no UTXO
    /// was found, or of its ML-DSA variant for an account of a 24-word phrase.
    // ponytail: the address changes only once a payment to it is confirmed, so
    // two payers asked before then pay the same one, which links them. Count
    // the addresses handed out in the state file if that privacy matters.
    pub fn receiving_address(&self, network: Network) -> String {
        let key_type = KeyType::Generation;
        let index = self.used.get(&key_type).copied().unwrap_or(0);
        match &self.public_keys {
            None => self
                .seed_manager
                .spending_key(key_type, index)
                .expect("the seed manager derives receiving-address keys")
                .to_address()
                .to_bech32m(network)
                .expect("a receiving address has an encoding"),
            Some(public_keys) => self
                .seed_manager
                .ml_dsa_key(key_type, index, &public_keys(index))
                .to_address()
                .to_bech32m(network),
        }
    }

    /// Derive the keys that come into the window.
    fn derive_keys(&mut self) {
        let key_types: &[KeyType] = match self.public_keys {
            Some(_) => &ML_DSA_KEY_TYPES,
            None => &KEY_TYPES,
        };
        for &key_type in key_types {
            let end = self.used.get(&key_type).copied().unwrap_or(0) + self.num_future_keys;
            let start = self
                .keys
                .iter()
                .filter(|(derived_type, ..)| *derived_type == key_type)
                .count() as u64;
            for index in start..end {
                if let Some((key, lock_script_hash)) = self.key(key_type, index) {
                    self.keys.push((key_type, index, key, lock_script_hash));
                }
            }
        }
    }

    /// The key of type `key_type` at `index`, and the lock script hash of the
    /// UTXOs it receives.
    fn key(&mut self, key_type: KeyType, index: u64) -> Option<(SpendingKey, Digest)> {
        let Some(public_keys) = &self.public_keys else {
            let key = self.seed_manager.spending_key(key_type, index)?;
            let lock_script_hash = key.lock_script_hash();
            return Some((key, lock_script_hash));
        };

        let public_key = public_keys(index);
        let variant = self.seed_manager.ml_dsa_key(key_type, index, &public_key);
        let lock_script_hash = *self
            .lock_script_hashes
            .entry(index)
            .or_insert_with(|| variant.lock().lock_script().hash());

        Some((variant.key().clone(), lock_script_hash))
    }

    /// The addition records among `outputs` of the UTXOs that the scanner would
    /// find if a block contained `outputs` and `announcements`.
    pub(super) fn would_find(
        &self,
        announcements: &[Announcement],
        outputs: &[AdditionRecord],
    ) -> HashSet<AdditionRecord> {
        scan::utxos_announced_to_locked_keys(announcements, outputs, self.keys.iter().cloned())
            .into_iter()
            .map(|(.., incoming)| incoming)
            .filter(|incoming| known_coins_are_valid(&incoming.utxo))
            .map(|incoming| incoming.addition_record())
            .collect()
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
        let announced = scan::utxos_announced_to_locked_keys(
            &block.announcements,
            &block.outputs,
            self.keys.iter().cloned(),
        );
        for (key_type, index, _) in &announced {
            let used = self.used.entry(*key_type).or_default();
            *used = (*used).max(index + 1);
        }
        let guessing_keys = self
            .keys
            .iter()
            .filter(|_| self.public_keys.is_none())
            .map(|(_, _, key, _)| key.clone());
        let guessed = scan::guesser_fee_utxos(
            &block.guesser_receiver_data,
            block.id.hash,
            block.guesser_utxos.clone(),
            guessing_keys,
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
        let premined = self.premine_utxos(block);
        self.derive_keys();

        // A UTXO with an invalid coin of a type script that `neptune-core`
        // knows can never be spent, so it is not the wallet's, as in
        // `neptune-core`'s wallet. Whether a coin of another type script is
        // valid, only its dapp can tell, so a UTXO that carries one is
        // kept. Every leaf whose addition record is that of a UTXO found is
        // one.
        let incoming: HashMap<AdditionRecord, IncomingUtxo> = announced
            .into_iter()
            .map(|(_, _, incoming)| incoming)
            .chain(guessed)
            .chain(composed)
            .chain(premined)
            .filter(|incoming| known_coins_are_valid(&incoming.utxo))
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

    /// The premine UTXOs of the wallet's that `block` creates, if it is a
    /// genesis block, for an 18-word phrase.
    ///
    /// A premine UTXO has no announcement. Its lock script is that of a
    /// generation key at an index below [`NUM_PREMINE_KEYS`], and its sender
    /// randomness is that of the network. The scanner does not know the
    /// network, so it takes every network's sender randomness that gives an
    /// addition record of the block.
    // ponytail: up to 259 commitments per premine UTXO of the wallet's, once,
    // at the genesis block; give the scanner the network if that ever matters.
    fn premine_utxos(&mut self, block: &ObservedBlock) -> Vec<IncomingUtxo> {
        if !block.id.height.is_genesis() || self.public_keys.is_some() {
            return vec![];
        }
        let outputs: HashSet<_> = block.outputs.iter().collect();
        let mut found = vec![];
        for index in 0..NUM_PREMINE_KEYS {
            let key = self
                .seed_manager
                .spending_key(KeyType::Generation, index)
                .expect("the seed manager derives receiving-address keys");
            let lock_script_hash = key.lock_script_hash();
            for utxo in Block::premine_utxos() {
                if utxo.lock_script_hash() != lock_script_hash {
                    continue;
                }
                let incoming = networks()
                    .map(|network| IncomingUtxo {
                        utxo: utxo.clone(),
                        sender_randomness: Block::premine_sender_randomness(network),
                        receiver_preimage: key.privacy_preimage(),
                        is_guesser_fee: false,
                    })
                    .find(|incoming| outputs.contains(&incoming.addition_record()));
                if let Some(incoming) = incoming {
                    let used = self.used.entry(KeyType::Generation).or_default();
                    *used = (*used).max(index + 1);
                    found.push(incoming);
                }
            }
        }
        found
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use neptune_consensus::block::guesser_receiver_data::GuesserReceiverData;
    use neptune_consensus::transaction::announcement::Announcement;
    use neptune_consensus::transaction::utxo::Coin;
    use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;
    use neptune_mutator_set::commit;
    use neptune_primitives::block_height::BlockHeight;
    use neptune_primitives::timestamp::Timestamp;
    use neptune_wallet::secret_key_material::SecretKeyMaterial;
    use neptune_wallet::utxo_notification::UtxoNotificationPayload;
    use neptune_wallet::wallet_entropy::WalletEntropy;

    use super::*;
    use crate::chain::BlockId;
    use crate::wallet::keys::Phrase;

    pub(crate) const PHRASE: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon \
        abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
        abandon abandon abandon abandon abandon art";

    /// The seed manager of account 0 of the phrase, and the public keys of its
    /// signing keys.
    pub(crate) fn account() -> (SeedManager, PublicKeys) {
        account_number(0)
    }

    fn account_number(account: u32) -> (SeedManager, PublicKeys) {
        let node = Phrase::parse(PHRASE).unwrap().coin_type_node("").unwrap();
        let entropy = node.viewing_node(account).unwrap().viewing_entropy();
        let public_keys: PublicKeys = Box::new(move |index| {
            node.signing_key(account, index.try_into().unwrap())
                .unwrap()
                .public_key()
        });

        (SeedManager::viewing(entropy), public_keys)
    }

    /// A UTXO paid to the key of type `key_type` at `index`, announced to it,
    /// and locked by its ML-DSA variant's lock script if `variant`, and by
    /// the key's own hash lock otherwise.
    pub(crate) fn pay(
        key_type: KeyType,
        index: u64,
        variant: bool,
    ) -> (AdditionRecord, Announcement) {
        let coin = Coin::new_native_currency(NativeCurrencyAmount::coins(1));
        pay_coins(key_type, index, variant, vec![coin])
    }

    /// A UTXO of `coins`, paid as [`pay`] pays.
    pub(crate) fn pay_coins(
        key_type: KeyType,
        index: u64,
        variant: bool,
        coins: Vec<Coin>,
    ) -> (AdditionRecord, Announcement) {
        pay_coins_to(account(), key_type, index, variant, coins)
    }

    /// A UTXO paid to the ML-DSA variant of a key of the account `account`.
    pub(crate) fn pay_account(
        account: u32,
        key_type: KeyType,
        index: u64,
    ) -> (AdditionRecord, Announcement) {
        let coin = Coin::new_native_currency(NativeCurrencyAmount::coins(1));
        pay_coins_to(account_number(account), key_type, index, true, vec![coin])
    }

    fn pay_coins_to(
        (seed_manager, public_keys): (SeedManager, PublicKeys),
        key_type: KeyType,
        index: u64,
        variant: bool,
        coins: Vec<Coin>,
    ) -> (AdditionRecord, Announcement) {
        let ml_dsa_key = seed_manager.ml_dsa_key(key_type, index, &public_keys(index));
        let lock_script_hash = if variant {
            ml_dsa_key.lock().lock_script().hash()
        } else {
            ml_dsa_key.key().lock_script_hash()
        };
        let utxo = Utxo::new(lock_script_hash, coins);
        let payload = UtxoNotificationPayload::new(utxo.clone(), rand::random());
        let address = ml_dsa_key.key().to_address();

        (
            commit(
                Tip5::hash(&utxo),
                payload.sender_randomness,
                address.privacy_digest(),
            ),
            address.generate_announcement(payload),
        )
    }

    /// The block at `height` with these outputs, the first of them leaf
    /// `first_leaf_index`, announcements and spends, and no guesser reward.
    pub(crate) fn block(
        height: u64,
        first_leaf_index: u64,
        payments: Vec<(AdditionRecord, Announcement)>,
        spent: Vec<AbsoluteIndexSet>,
    ) -> ObservedBlock {
        let (outputs, announcements) = payments.into_iter().unzip();
        ObservedBlock {
            id: BlockId {
                height: BlockHeight::new(height.into()),
                hash: rand::random(),
            },
            parent: rand::random(),
            timestamp: Timestamp::default(),
            first_leaf_index,
            announcements,
            outputs,
            spent,
            guesser_receiver_data: GuesserReceiverData {
                receiver_digest: Digest::default(),
                lock_script_hash: Digest::default(),
            },
            guesser_utxos: vec![],
        }
    }

    /// An account of a 24-word phrase finds the UTXOs paid to the ML-DSA
    /// variants of its receiving-address and viewing-address keys, at their
    /// leafs, and not one locked by a key's own hash lock, which its keys
    /// cannot spend; it widens its window as it finds UTXOs; and it notices
    /// the spend of a UTXO it tracks.
    /// The devnet wallet finds premine UTXO 0 in the genesis block of every
    /// network, whose sender randomness differs, and uses its key's index.
    /// Another 18-word phrase finds no premine UTXO.
    #[test]
    fn the_premine_holder_finds_its_premine_utxo() {
        for network in [Network::Main, Network::RegTest, Network::Testnet(17)] {
            let genesis = Block::genesis(network);
            let block = ObservedBlock::from_kernel(genesis.hash(), &genesis.kernel).unwrap();
            let devnet = SeedManager::legacy(WalletEntropy::devnet_wallet().into());
            let mut scanner = Scanner::new(devnet, 25, None);
            let scanned = scanner.scan(&block, &HashSet::new());
            let [found] = scanned.found.try_into().unwrap();
            assert_eq!(Block::premine_utxos()[0], found.incoming.utxo);
            let leaf = block
                .outputs
                .iter()
                .position(|output| *output == found.incoming.addition_record());
            assert_eq!(Some(found.aocl_leaf_index), leaf.map(|leaf| leaf as u64));
            assert!(scanner.used().contains_key(&KeyType::Generation));

            let words = "legal winner thank year wave sausage worth useful legal winner \
                thank year wave sausage worth useful legal will";
            let other = SecretKeyMaterial::from_phrase(words.split_whitespace()).unwrap();
            let other = SeedManager::legacy(other);
            let mut scanner = Scanner::new(other, 25, None);
            assert!(scanner.scan(&block, &HashSet::new()).found.is_empty());
        }
    }

    #[test]
    fn a_24_word_account_finds_the_utxos_of_its_ml_dsa_variants() {
        let (seed_manager, public_keys) = account();
        let mut scanner = Scanner::ml_dsa(seed_manager, public_keys, 3);

        let receiving = pay(KeyType::Generation, 2, true);
        let viewing = pay(KeyType::ViewingAddress, 0, true);
        let own_lock = pay(KeyType::Generation, 1, false);
        let beyond_window = pay(KeyType::Generation, 5, true);
        let first = block(
            1,
            10,
            vec![receiving.clone(), own_lock, viewing.clone(), beyond_window],
            vec![],
        );
        let scanned = scanner.scan(&first, &HashSet::new());
        let found: Vec<_> = scanned
            .found
            .iter()
            .map(|found| (found.aocl_leaf_index, found.incoming.addition_record()))
            .collect();
        assert_eq!(vec![(10, receiving.0), (12, viewing.0)], found);
        assert!(scanned.spent.is_empty());

        // Index 2 was used, so index 5 is now within 3 of it, and index 9 is
        // not.
        let tracked: HashSet<_> = scanned
            .found
            .iter()
            .map(FoundUtxo::absolute_index_set)
            .collect();
        let spent = scanned.found[0].absolute_index_set();
        let within_window = pay(KeyType::Generation, 5, true);
        let second = block(
            2,
            20,
            vec![within_window.clone(), pay(KeyType::Generation, 9, true)],
            vec![
                AbsoluteIndexSet::compute(rand::random(), rand::random(), rand::random(), 0),
                spent,
            ],
        );
        let scanned = scanner.scan(&second, &tracked);
        let found: Vec<_> = scanned
            .found
            .iter()
            .map(|found| (found.aocl_leaf_index, found.incoming.addition_record()))
            .collect();
        assert_eq!(vec![(20, within_window.0)], found);
        assert_eq!(vec![spent], scanned.spent);
    }
}
