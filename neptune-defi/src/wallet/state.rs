//! The wallet's UTXOs, kept in step with the chain by a [`Driver`], and saved
//! between runs.
//!
//! The state of one account is its UTXOs, spent and unspent, its scanner's
//! window, and the blocks its driver applied. [`save`] writes these to a file
//! and [`load`] reads them back, so that a restarted wallet catches up from
//! the block it applied last.
//!
//! The file reveals the account's balance and which transactions spend its
//! UTXOs, so only the user may read it, and when the key file is encrypted,
//! the state file is encrypted too, under the key file's [`StateKey`].

use std::collections::HashMap;
use std::collections::HashSet;
use std::io;
use std::io::Write;
use std::path::Path;

use aes_gcm::aead::Aead;
use aes_gcm::aead::Payload;
use aes_gcm::Nonce;
use neptune_consensus::transaction::primitive_witness::PrimitiveWitness;
use neptune_consensus::transaction::transaction_kernel::TransactionKernel;
use neptune_consensus::transaction::utxo::Utxo;
use neptune_mutator_set::removal_record::absolute_index_set::AbsoluteIndexSet;
use neptune_primitives::timestamp::Timestamp;
use neptune_wallet::address::KeyType;
use serde::Deserialize;
use serde::Serialize;
use tasm_lib::prelude::Digest;
use zeroize::Zeroizing;

use super::keys::StateKey;
use super::scan::FoundUtxo;
use super::scan::Scanner;
use crate::chain::BlockId;
use crate::chain::ObservedBlock;
use crate::driver::ChainState;
use crate::driver::Driver;

/// A UTXO of the wallet's: what spending it takes, the block that created it,
/// and the block that spent it, if one did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletUtxo {
    pub utxo: Utxo,
    pub sender_randomness: Digest,
    pub receiver_preimage: Digest,
    pub is_guesser_fee: bool,
    pub aocl_leaf_index: u64,

    /// The absolute index set that the UTXO's spend reveals.
    pub absolute_index_set: AbsoluteIndexSet,

    pub found_in: BlockId,
    pub spent_in: Option<BlockId>,
}

impl WalletUtxo {
    fn new(found: FoundUtxo, found_in: BlockId) -> Self {
        Self {
            absolute_index_set: found.absolute_index_set(),
            utxo: found.incoming.utxo,
            sender_randomness: found.incoming.sender_randomness,
            receiver_preimage: found.incoming.receiver_preimage,
            is_guesser_fee: found.incoming.is_guesser_fee,
            aocl_leaf_index: found.aocl_leaf_index,
            found_in,
            spent_in: None,
        }
    }
}

/// The inputs of a transaction the wallet built, which no further
/// transaction of the wallet's spends until the reservation clears or is
/// released.
///
/// A reservation clears when a block spends one of its inputs: the
/// transaction was confirmed, or another spent an input and the transaction
/// can no longer be. It also clears when the transaction retires, which is at
/// the first block whose timestamp is at least `retirement`: a block's
/// timestamp exceeds its parent's, and no block whose timestamp exceeds
/// `retirement` may confirm the transaction, so no descendant of that block
/// can.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reservation {
    pub inputs: Vec<AbsoluteIndexSet>,

    /// When the transaction retires, if it does.
    pub retirement: Option<Timestamp>,

    pub cleared_in: Option<BlockId>,
}

/// The UTXOs of one account, the reservations of its own transactions'
/// inputs, and the scanner that finds them.
#[derive(Debug)]
pub struct WalletState {
    scanner: Scanner,
    utxos: Vec<WalletUtxo>,
    reservations: Vec<Reservation>,
}

impl WalletState {
    /// The state of an account that has applied no block, whose UTXOs
    /// `scanner` finds.
    pub fn new(scanner: Scanner) -> Self {
        Self {
            scanner,
            utxos: vec![],
            reservations: vec![],
        }
    }

    /// The reservations, cleared or not, in the order they were made.
    pub fn reservations(&self) -> &[Reservation] {
        &self.reservations
    }

    /// The absolute index sets of the inputs that a reservation holds.
    pub fn reserved(&self) -> HashSet<AbsoluteIndexSet> {
        self.reservations
            .iter()
            .filter(|reservation| reservation.cleared_in.is_none())
            .flat_map(|reservation| reservation.inputs.iter().copied())
            .collect()
    }

    /// Reserve the inputs of `witness`, a transaction the wallet built.
    pub fn reserve(&mut self, witness: &PrimitiveWitness) {
        self.reserve_inputs(
            inputs_of(&witness.kernel),
            witness.kernel.earliest_retirement(),
        );
    }

    fn reserve_inputs(&mut self, inputs: Vec<AbsoluteIndexSet>, retirement: Option<Timestamp>) {
        self.reservations.push(Reservation {
            inputs,
            retirement,
            cleared_in: None,
        });
    }

    /// Release the reservation of the inputs of `transaction`, which the
    /// wallet built and will not submit, so that other transactions may
    /// spend them.
    pub fn release(&mut self, transaction: &TransactionKernel) {
        let inputs = inputs_of(transaction);
        self.reservations
            .retain(|reservation| reservation.cleared_in.is_some() || reservation.inputs != inputs);
    }

    /// The scanner that finds the account's UTXOs, and knows their keys.
    pub fn scanner(&self) -> &Scanner {
        &self.scanner
    }

    /// The UTXOs found, spent and unspent, in the order they were found.
    pub fn utxos(&self) -> &[WalletUtxo] {
        &self.utxos
    }

    /// Per key type, one more than the highest index at which a UTXO was
    /// found.
    pub fn used(&self) -> &HashMap<KeyType, u64> {
        self.scanner.used()
    }
}

/// The absolute index sets of the inputs of `transaction`.
fn inputs_of(transaction: &TransactionKernel) -> Vec<AbsoluteIndexSet> {
    transaction
        .inputs
        .iter()
        .map(|input| input.absolute_indices)
        .collect()
}

impl ChainState for WalletState {
    // ponytail: collects the index sets of all unspent UTXOs on every block.
    // Keep the set alongside the UTXOs if a catch-up measurably notices.
    fn apply(&mut self, block: &ObservedBlock) {
        let tracked: HashSet<AbsoluteIndexSet> = self
            .utxos
            .iter()
            .filter(|utxo| utxo.spent_in.is_none())
            .map(|utxo| utxo.absolute_index_set)
            .collect();
        let scanned = self.scanner.scan(block, &tracked);

        let spent: HashSet<_> = scanned.spent.into_iter().collect();
        for utxo in &mut self.utxos {
            if utxo.spent_in.is_none() && spent.contains(&utxo.absolute_index_set) {
                utxo.spent_in = Some(block.id);
            }
        }
        for reservation in &mut self.reservations {
            let retired = reservation
                .retirement
                .is_some_and(|retirement| retirement <= block.timestamp);
            if reservation.cleared_in.is_none()
                && (retired || reservation.inputs.iter().any(|input| spent.contains(input)))
            {
                reservation.cleared_in = Some(block.id);
            }
        }
        self.utxos.extend(
            scanned
                .found
                .into_iter()
                .map(|found| WalletUtxo::new(found, block.id)),
        );
    }

    /// Every block applied after `ancestor` is higher than it, so the UTXOs
    /// they created are dropped, and their spends and the reservations they
    /// cleared undone, by height.
    ///
    /// The scanner's window is not narrowed. A wider window scans more of the
    /// account's own keys, so it finds every UTXO the narrower one finds and
    /// no UTXO that is not the account's; `neptune-core`'s key counters do
    /// not go back on a reorganization either.
    fn roll_back_to(&mut self, ancestor: BlockId) {
        let after = |id: &BlockId| id.height > ancestor.height;
        self.utxos.retain(|utxo| !after(&utxo.found_in));
        for utxo in &mut self.utxos {
            if utxo.spent_in.as_ref().is_some_and(after) {
                utxo.spent_in = None;
            }
        }
        for reservation in &mut self.reservations {
            if reservation.cleared_in.as_ref().is_some_and(after) {
                reservation.cleared_in = None;
            }
        }
    }
}

/// What [`save`] writes, as JSON.
#[derive(Serialize, Deserialize)]
struct Saved {
    applied: Vec<BlockId>,
    used: Vec<(KeyType, u64)>,
    utxos: Vec<WalletUtxo>,
    reservations: Vec<Reservation>,
}

/// The only version of the state file.
const STATE_FILE_VERSION: u8 = 1;

/// The state file's flag for JSON in plaintext.
const STATE_FILE_PLAINTEXT: u8 = 0;

/// The state file's flag for encrypted JSON.
const STATE_FILE_ENCRYPTED: u8 = 1;

const STATE_FILE_NONCE_LEN: usize = 12;

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Write the state of `driver` to `path`, encrypted under `key` if one is
/// given.
///
/// The file is a version byte, 1, and a flag byte. If the flag is 0, the
/// state follows as JSON. If it is 1, a random 12-byte nonce follows, and then
/// the AES-256-GCM encryption of the JSON under `key`, with its tag, and with
/// the version and flag bytes as associated data.
///
/// The file is replaced only once the new one is on disk, so a crash leaves
/// either the old state or the new one. On Unix, only the user may read or
/// write it.
pub fn save(driver: &Driver<WalletState>, path: &Path, key: Option<&StateKey>) -> io::Result<()> {
    let state = driver.state();
    let saved = Saved {
        applied: driver.applied().collect(),
        used: state.used().iter().map(|(&t, &n)| (t, n)).collect(),
        utxos: state.utxos.clone(),
        reservations: state.reservations.clone(),
    };
    let json = Zeroizing::new(serde_json::to_vec(&saved).map_err(io::Error::other)?);

    let bytes = match key {
        None => [&[STATE_FILE_VERSION, STATE_FILE_PLAINTEXT][..], &json].concat(),
        Some(key) => {
            let header = [STATE_FILE_VERSION, STATE_FILE_ENCRYPTED];
            let nonce: [u8; STATE_FILE_NONCE_LEN] = rand::random();
            let ciphertext = key
                .cipher()
                .encrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: &json,
                        aad: &header,
                    },
                )
                .map_err(|_| io::Error::other("the state cannot be encrypted"))?;
            [&header[..], &nonce, &ciphertext].concat()
        }
    };

    // A file left over from a crash may have other permissions, and the
    // permissions below apply only to a new file.
    let temporary = path.with_extension("tmp");
    match std::fs::remove_file(&temporary) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temporary)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    std::fs::rename(&temporary, path)
}

/// The driver whose state [`save`] wrote to `path`, with `scanner` to find
/// further UTXOs, or `None` if there is no such file.
///
/// `key` must be the one the file was saved under, or `None` if it was saved
/// in plaintext; any other is refused, so that a state file is never read
/// with the wrong key file or replaced by a plaintext one unnoticed.
/// `scanner` must scan the keys of the account whose state was saved; it
/// continues from the saved window.
pub fn load(
    path: &Path,
    key: Option<&StateKey>,
    mut scanner: Scanner,
    depth: usize,
) -> io::Result<Option<Driver<WalletState>>> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };

    let json = match (bytes.as_slice(), key) {
        ([STATE_FILE_VERSION, STATE_FILE_PLAINTEXT, json @ ..], None) => {
            Zeroizing::new(json.to_vec())
        }
        ([STATE_FILE_VERSION, STATE_FILE_ENCRYPTED, rest @ ..], Some(key))
            if rest.len() >= STATE_FILE_NONCE_LEN =>
        {
            let (nonce, ciphertext) = rest.split_at(STATE_FILE_NONCE_LEN);
            Zeroizing::new(
                key.cipher()
                    .decrypt(
                        Nonce::from_slice(nonce),
                        Payload {
                            msg: ciphertext,
                            aad: &bytes[..2],
                        },
                    )
                    .map_err(|_| {
                        invalid("the state file was altered or saved under another key")
                    })?,
            )
        }
        ([STATE_FILE_VERSION, STATE_FILE_PLAINTEXT, ..], Some(_)) => {
            return Err(invalid(
                "the state file is not encrypted, but the key file is",
            ));
        }
        ([STATE_FILE_VERSION, STATE_FILE_ENCRYPTED, ..], None) => {
            return Err(invalid(
                "the state file is encrypted, but the key file is not",
            ));
        }
        _ => return Err(invalid("not a state file of this wallet")),
    };
    let saved: Saved = serde_json::from_slice(&json).map_err(io::Error::other)?;

    scanner.resume(saved.used.into_iter().collect());
    let state = WalletState {
        scanner,
        utxos: saved.utxos,
        reservations: saved.reservations,
    };

    Ok(Some(Driver::resume(state, saved.applied, depth)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet::keys::Phrase;
    use crate::wallet::keys::StoredNode;
    use crate::wallet::scan::tests::account;
    use crate::wallet::scan::tests::block;
    use crate::wallet::scan::tests::pay;
    use crate::wallet::scan::tests::PHRASE;

    fn state() -> WalletState {
        WalletState::new(scanner())
    }

    /// A block that creates a UTXO at index 2 of the receiving-address keys.
    fn creating() -> ObservedBlock {
        block(1, 0, vec![pay(KeyType::Generation, 2, true)], vec![])
    }

    /// A block that spends the first UTXO of `state` and creates another.
    fn spending(state: &WalletState) -> ObservedBlock {
        block(
            2,
            10,
            vec![pay(KeyType::ViewingAddress, 1, true)],
            vec![state.utxos()[0].absolute_index_set],
        )
    }

    /// Rolling back to a block restores the UTXOs as they were after it: the
    /// ones created later are gone, and the ones spent later are unspent.
    #[test]
    fn a_reorganization_restores_the_earlier_state() {
        let mut state = state();
        let created = creating();
        state.apply(&created);
        let before = state.utxos().to_vec();
        assert_eq!(1, before.len());

        let spending = spending(&state);
        state.apply(&spending);
        assert_eq!(2, state.utxos().len());
        assert_eq!(Some(spending.id), state.utxos()[0].spent_in);

        state.roll_back_to(created.id);
        assert_eq!(before, state.utxos());
    }

    /// A reservation clears when a block spends one of its inputs, is in
    /// force again when that block is rolled back, and is saved with the
    /// state.
    #[test]
    fn a_reservation_clears_with_the_spend_of_an_input() {
        let mut state = state();
        let created = creating();
        state.apply(&created);
        let input = state.utxos()[0].absolute_index_set;
        let other = AbsoluteIndexSet::compute(rand::random(), rand::random(), rand::random(), 0);
        state.reserve_inputs(vec![input, other], None);
        assert_eq!(HashSet::from([input, other]), state.reserved());

        let spending = spending(&state);
        state.apply(&spending);
        assert!(state.reserved().is_empty());
        assert_eq!(Some(spending.id), state.reservations()[0].cleared_in);

        let mut driver = Driver::resume(state, vec![created.id, spending.id], 10);
        let directory = std::env::temp_dir()
            .join("neptune-defi-tests")
            .join(format!("{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("account-0.json");
        save(&driver, &path, None).unwrap();
        let loaded = load(&path, None, scanner(), 10).unwrap().unwrap();
        assert_eq!(driver.state().reservations(), loaded.state().reservations());

        driver.state_mut().roll_back_to(created.id);
        assert_eq!(HashSet::from([input, other]), driver.state().reserved());
    }

    /// A reservation holds through a block a millisecond before its
    /// transaction retires, clears at a block with exactly the retirement's
    /// timestamp, though no block spent its inputs, and is in force again when
    /// that block is rolled back.
    #[test]
    fn a_reservation_clears_when_its_transaction_retires() {
        let mut state = state();
        let created = creating();
        state.apply(&created);
        let input = state.utxos()[0].absolute_index_set;
        let retirement = created.timestamp + Timestamp::hours(6);
        state.reserve_inputs(vec![input], Some(retirement));

        let mut before = block(2, 10, vec![], vec![]);
        before.timestamp = retirement - Timestamp::millis(1);
        state.apply(&before);
        assert_eq!(HashSet::from([input]), state.reserved());

        let mut at = block(3, 10, vec![], vec![]);
        at.timestamp = retirement;
        state.apply(&at);
        assert!(state.reserved().is_empty());
        assert_eq!(Some(at.id), state.reservations()[0].cleared_in);
        assert_eq!(None, state.utxos()[0].spent_in);

        state.roll_back_to(before.id);
        assert_eq!(HashSet::from([input]), state.reserved());
    }

    fn scanner() -> Scanner {
        let (seed_manager, public_keys) = account();
        Scanner::ml_dsa(seed_manager, public_keys, 3)
    }

    /// The state key of the stored node of `phrase`, with `passphrase` the
    /// BIP-39 passphrase.
    fn state_key(phrase: &str, passphrase: &str) -> StateKey {
        let node = Phrase::parse(phrase)
            .unwrap()
            .coin_type_node(passphrase)
            .unwrap();
        StoredNode::CoinType(node).state_key()
    }

    /// A driver that applied a block creating a UTXO and one spending it, and
    /// a fresh directory.
    fn saved_driver() -> (Driver<WalletState>, std::path::PathBuf) {
        let mut state = state();
        let created = creating();
        state.apply(&created);
        let spending = spending(&state);
        state.apply(&spending);
        let driver = Driver::resume(state, vec![created.id, spending.id], 10);

        let directory = std::env::temp_dir()
            .join("neptune-defi-tests")
            .join(format!("{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&directory).unwrap();
        (driver, directory)
    }

    /// A saved driver loads with the same blocks applied, the same UTXOs and
    /// the same window, in plaintext and encrypted alike, and a missing file
    /// loads as none.
    #[test]
    fn a_saved_driver_loads_as_it_was() {
        let (driver, directory) = saved_driver();
        let key = state_key(PHRASE, "");
        for key in [None, Some(&key)] {
            let path = directory.join("account-0.json");
            save(&driver, &path, key).unwrap();

            let loaded = load(&path, key, scanner(), 10).unwrap().unwrap();
            assert_eq!(
                driver.applied().collect::<Vec<_>>(),
                loaded.applied().collect::<Vec<_>>()
            );
            assert_eq!(driver.state().utxos(), loaded.state().utxos());
            assert_eq!(driver.state().used(), loaded.state().used());
            assert_eq!(Some(&3), loaded.state().used().get(&KeyType::Generation));
        }

        assert!(load(&directory.join("none.json"), None, scanner(), 10)
            .unwrap()
            .is_none());
    }

    /// An encrypted state file shows none of the state, and loads only under
    /// the key it was saved under: not under another key, not without one,
    /// and not once altered. A plaintext file does not load under a key. On
    /// Unix, only the user may read or write either.
    #[test]
    fn a_state_file_loads_only_under_its_own_key() {
        let (driver, directory) = saved_driver();
        let key = state_key(PHRASE, "");
        let other = state_key(PHRASE, "another passphrase");

        let encrypted = directory.join("encrypted.json");
        save(&driver, &encrypted, Some(&key)).unwrap();
        let bytes = std::fs::read(&encrypted).unwrap();
        assert_eq!([STATE_FILE_VERSION, STATE_FILE_ENCRYPTED], bytes[..2]);
        let shown = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
        assert!(!shown(b"utxos"));
        assert!(!shown(b"applied"));

        for wrong in [Some(&other), None] {
            assert_eq!(
                io::ErrorKind::InvalidData,
                load(&encrypted, wrong, scanner(), 10).unwrap_err().kind()
            );
        }
        for position in [1, 2, bytes.len() - 1] {
            let mut altered = bytes.clone();
            altered[position] ^= 1;
            std::fs::write(&encrypted, &altered).unwrap();
            assert!(load(&encrypted, Some(&key), scanner(), 10).is_err());
        }

        let plaintext = directory.join("plaintext.json");
        save(&driver, &plaintext, None).unwrap();
        assert_eq!(
            io::ErrorKind::InvalidData,
            load(&plaintext, Some(&key), scanner(), 10)
                .unwrap_err()
                .kind()
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for path in [&encrypted, &plaintext] {
                let mode = std::fs::metadata(path).unwrap().permissions().mode();
                assert_eq!(0o600, mode & 0o777);
            }
        }
    }
}
