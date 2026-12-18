//! The wallet's UTXOs, kept in step with the chain by a [`Driver`], and saved
//! between runs.
//!
//! The state of one account is its UTXOs, spent and unspent, the transactions
//! it sent and what became of them, its scanner's window, and the blocks its
//! driver applied. [`save`] writes these to a file
//! and [`load`] reads them back, so that a restarted wallet catches up from
//! the block it applied last.
//!
//! The file reveals the account's balance, which transactions spend its UTXOs,
//! and whom the account paid, so only the user may read it, and when the key file is encrypted,
//! the state file is encrypted too, under the key file's [`StateKey`].

use std::collections::HashMap;
use std::collections::HashSet;
use std::io;
use std::io::Write;
use std::path::Path;

use aes_gcm::aead::Aead;
use aes_gcm::aead::Payload;
use aes_gcm::Nonce;
use neptune_consensus::transaction::announcement::Announcement;
use neptune_consensus::transaction::transaction_kernel::TransactionKernel;
use neptune_consensus::transaction::utxo::Coin;
use neptune_consensus::transaction::utxo::Utxo;
use neptune_consensus::type_scripts::known_type_scripts::is_known_type_script;
use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;
use neptune_mutator_set::removal_record::absolute_index_set::AbsoluteIndexSet;
use neptune_primitives::timestamp::Timestamp;
use neptune_wallet::address::KeyType;
use serde::Deserialize;
use serde::Serialize;
use tasm_lib::prelude::Digest;
use tasm_lib::prelude::Tip5;
use tasm_lib::triton_vm::prelude::BFieldCodec;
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
    /// The UTXO's coins of type scripts that `neptune-core` does not know,
    /// such as tokens. The wallet spends a UTXO that carries one only in a
    /// transaction that the coins' contract asks for, since only the contract
    /// can compute the witness that their type script takes.
    pub fn other_coins(&self) -> impl Iterator<Item = &Coin> + '_ {
        self.utxo
            .coins()
            .iter()
            .filter(|coin| !is_known_type_script(coin.type_script_hash))
    }

    /// What names the UTXO to a contract: the hash of its absolute index set.
    pub fn id(&self) -> Digest {
        Tip5::hash(&self.absolute_index_set)
    }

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

/// A payment to someone, as the user asked for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Payment {
    /// The recipient's address, encoded for the wallet's network.
    pub address: String,
    pub amount: NativeCurrencyAmount,

    /// What is paid besides NPT, in a contract's transaction.
    #[serde(default)]
    pub other_coins: Vec<Coin>,
}

/// What became of a transaction, according to the blocks applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Outcome {
    /// The block contains the transaction.
    Confirmed,

    /// The block spends an input of the transaction without containing the
    /// transaction, so no descendant of the block can contain it.
    Conflicted,

    /// The block's timestamp is at least the transaction's retirement. A
    /// block's timestamp exceeds its parent's, and no block whose timestamp
    /// exceeds the retirement may contain the transaction, so no descendant
    /// of the block can.
    Retired,
}

/// A transaction the wallet built. No other transaction of the wallet's
/// spends its inputs if and only if it has no outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentTransaction {
    /// The payments asked for; none for a consolidation.
    pub payments: Vec<Payment>,

    /// The name of the contract that asked for the transaction, if one did.
    #[serde(default)]
    pub contract: Option<String>,
    pub fee: NativeCurrencyAmount,
    pub timestamp: Timestamp,

    pub inputs: Vec<AbsoluteIndexSet>,
    pub announcements: Vec<Announcement>,

    /// When the transaction retires, if it does.
    pub retirement: Option<Timestamp>,

    /// Whether a node may have the transaction. It is set, and saved, before
    /// the transaction is first sent.
    pub submitted: bool,

    /// What became of the transaction, and the block that decided it. A
    /// reorganization that removes the block removes the outcome.
    pub outcome: Option<(Outcome, BlockId)>,
}

impl SentTransaction {
    /// What identifies the transaction, as [`transaction_id`] gives it.
    pub fn id(&self) -> Digest {
        id_of(&self.inputs, &self.announcements)
    }

    /// What `block` makes of this transaction, if it decides it.
    ///
    /// The block contains the transaction if and only if it spends all the
    /// inputs and contains all the announcements. The announcements tell the
    /// transaction from another one with the same inputs, since among them is
    /// the encrypted notification of an output, with its random sender
    /// randomness. The outputs are not compared: if the recipient spends an
    /// output before it is confirmed, chaining the two transactions cancels
    /// it, and the block does not show it.
    fn decided_by(&self, block: &ObservedBlock) -> Option<Outcome> {
        let is_spent = |input| block.spent.contains(input);
        if self.inputs.iter().any(is_spent) {
            let is_contained = self.inputs.iter().all(is_spent)
                && self
                    .announcements
                    .iter()
                    .all(|announcement| block.announcements.contains(announcement));
            return Some(if is_contained {
                Outcome::Confirmed
            } else {
                Outcome::Conflicted
            });
        }

        self.retirement
            .is_some_and(|retirement| retirement <= block.timestamp)
            .then_some(Outcome::Retired)
    }
}

/// The UTXOs of one account, the transactions it sent, and the scanner that
/// finds the UTXOs.
#[derive(Debug)]
pub struct WalletState {
    scanner: Scanner,
    utxos: Vec<WalletUtxo>,
    transactions: Vec<SentTransaction>,
}

impl WalletState {
    /// The state of an account that has applied no block, whose UTXOs
    /// `scanner` finds.
    pub fn new(scanner: Scanner) -> Self {
        Self {
            scanner,
            utxos: vec![],
            transactions: vec![],
        }
    }

    /// The transactions the wallet built, in the order it built them, but for
    /// those it did not send.
    pub fn transactions(&self) -> &[SentTransaction] {
        &self.transactions
    }

    /// The transaction that `id` identifies, if the wallet has a record of it.
    pub fn transaction(&self, id: Digest) -> Option<&SentTransaction> {
        self.transactions
            .iter()
            .find(|transaction| transaction.id() == id)
    }

    /// The absolute index sets of the inputs of the transactions without an
    /// outcome, which no other transaction may spend.
    pub fn reserved(&self) -> HashSet<AbsoluteIndexSet> {
        self.transactions
            .iter()
            .filter(|transaction| transaction.outcome.is_none())
            .flat_map(|transaction| transaction.inputs.iter().copied())
            .collect()
    }

    /// Record the transaction with kernel `kernel`, which the wallet built to
    /// make `payments`, for `contract` if a contract asked for it, and so
    /// reserve its inputs.
    pub fn record(
        &mut self,
        kernel: &TransactionKernel,
        payments: Vec<Payment>,
        contract: Option<String>,
    ) {
        self.transactions.push(SentTransaction {
            payments,
            contract,
            fee: kernel.fee,
            timestamp: kernel.timestamp,
            inputs: inputs_of(kernel),
            announcements: kernel.announcements.clone(),
            retirement: kernel.earliest_retirement(),
            submitted: false,
            outcome: None,
        });
    }

    /// The record of the transaction with kernel `kernel`.
    pub(super) fn transaction_mut(
        &mut self,
        kernel: &TransactionKernel,
    ) -> Option<&mut SentTransaction> {
        let id = transaction_id(kernel);
        self.transactions
            .iter_mut()
            .find(|transaction| transaction.id() == id)
    }

    /// Forget the transaction that `id` identifies, which the wallet built
    /// and will not send, so that others may spend its inputs. A transaction
    /// that a node may have is kept, since it may still be confirmed.
    pub fn release(&mut self, id: Digest) {
        self.transactions
            .retain(|transaction| transaction.submitted || transaction.id() != id);
    }

    /// Forget every block applied, but not the transactions sent, whose
    /// outcomes the blocks give again. After a reorganization deeper than the
    /// driver follows, the driver restarts and scans the chain again.
    pub fn forget_blocks(&mut self) {
        self.utxos.clear();
        for transaction in &mut self.transactions {
            transaction.outcome = None;
        }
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

/// What identifies the transaction with kernel `kernel`: the hash of its
/// inputs' absolute index sets and its announcements. Updating the transaction
/// to another mutator set changes neither.
pub fn transaction_id(kernel: &TransactionKernel) -> Digest {
    id_of(&inputs_of(kernel), &kernel.announcements)
}

fn id_of(inputs: &Vec<AbsoluteIndexSet>, announcements: &Vec<Announcement>) -> Digest {
    Tip5::hash_varlen(&[inputs.encode(), announcements.encode()].concat())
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
        for transaction in &mut self.transactions {
            if transaction.outcome.is_none() {
                transaction.outcome = transaction
                    .decided_by(block)
                    .map(|outcome| (outcome, block.id));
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
    /// they created are dropped, and their spends and the outcomes they
    /// decided undone, by height.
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
        for transaction in &mut self.transactions {
            if transaction.outcome.is_some_and(|(_, id)| after(&id)) {
                transaction.outcome = None;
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
    transactions: Vec<SentTransaction>,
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
/// A transaction that was not submitted is left out: its proof is not saved, so
/// it cannot be sent after a restart, and its inputs are spendable again.
///
/// The file is a version byte, 1, and a flag byte. If the flag is 0, the
/// state follows as JSON. If it is 1, a random 12-byte nonce follows, and then
/// the AES-256-GCM encryption of the JSON under `key`, with its tag, and with
/// the version and flag bytes as associated data.
///
/// The file is replaced only once the new one is on disk, so a crash leaves
/// either the old state or the new one. On Unix, once this returns without an
/// error, a power failure does not bring the old one back, and only the user
/// may read or write it.
pub fn save(driver: &Driver<WalletState>, path: &Path, key: Option<&StateKey>) -> io::Result<()> {
    let state = driver.state();
    let saved = Saved {
        applied: driver.applied().collect(),
        used: state.used().iter().map(|(&t, &n)| (t, n)).collect(),
        utxos: state.utxos.clone(),
        transactions: state
            .transactions
            .iter()
            .filter(|transaction| transaction.submitted)
            .cloned()
            .collect(),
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
    std::fs::rename(&temporary, path)?;

    // The rename itself is on disk only once the directory is.
    #[cfg(unix)]
    {
        let directory = path
            .parent()
            .filter(|directory| !directory.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        std::fs::File::open(directory)?.sync_all()?;
    }

    Ok(())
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
        transactions: saved.transactions,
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

    fn index_set() -> AbsoluteIndexSet {
        AbsoluteIndexSet::compute(rand::random(), rand::random(), rand::random(), 0)
    }

    fn announcement() -> Announcement {
        Announcement::new(vec![rand::random(), rand::random()])
    }

    /// When the transactions of [`sent`] retire.
    const RETIREMENT: Timestamp = Timestamp::hours(6);

    /// A submitted transaction of two inputs and two announcements.
    fn sent() -> SentTransaction {
        SentTransaction {
            payments: vec![Payment {
                address: "an address".to_string(),
                amount: NativeCurrencyAmount::coins(1_000_000),
                other_coins: vec![],
            }],
            contract: None,
            fee: NativeCurrencyAmount::from_nau(1),
            timestamp: Timestamp::default(),
            inputs: vec![index_set(), index_set()],
            announcements: vec![announcement(), announcement()],
            retirement: Some(RETIREMENT),
            submitted: true,
            outcome: None,
        }
    }

    fn state_with(transactions: Vec<SentTransaction>) -> WalletState {
        WalletState {
            transactions,
            ..state()
        }
    }

    fn outcomes(state: &WalletState) -> Vec<Option<Outcome>> {
        state
            .transactions()
            .iter()
            .map(|transaction| transaction.outcome.map(|(outcome, _)| outcome))
            .collect()
    }

    /// A block at `height` that contains `transaction` merged with another
    /// transaction, in another order, and none of its outputs.
    fn containing(height: u64, transaction: &SentTransaction) -> ObservedBlock {
        let mut block = block(height, 0, vec![], vec![index_set()]);
        block.spent.extend(transaction.inputs.iter().rev());
        block.announcements = vec![announcement()];
        block
            .announcements
            .extend(transaction.announcements.iter().rev().cloned());
        block
    }

    /// A block at `height` that decides `transaction` as `outcome`.
    fn deciding(height: u64, transaction: &SentTransaction, outcome: Outcome) -> ObservedBlock {
        match outcome {
            Outcome::Confirmed => containing(height, transaction),
            Outcome::Conflicted => block(height, 0, vec![], vec![transaction.inputs[0]]),
            Outcome::Retired => {
                let mut block = block(height, 0, vec![], vec![]);
                block.timestamp = RETIREMENT;
                block
            }
        }
    }

    const OUTCOMES: [Outcome; 3] = [Outcome::Confirmed, Outcome::Conflicted, Outcome::Retired];

    /// A transaction merged with another is confirmed, even if the block shows
    /// none of its outputs, as when their recipients spent them already.
    #[test]
    fn a_transaction_is_confirmed_without_its_outputs() {
        let transaction = sent();
        let block = containing(1, &transaction);
        assert!(block.outputs.is_empty());
        let mut state = state_with(vec![transaction]);
        state.apply(&block);
        assert_eq!(
            Some((Outcome::Confirmed, block.id)),
            state.transactions()[0].outcome
        );
        assert!(state.reserved().is_empty());
    }

    /// Another transaction that spends one input, or the very same inputs, as
    /// a second copy of the wallet may build, conflicts with a transaction; so
    /// does one that also has some of its announcements.
    #[test]
    fn another_spend_of_an_input_is_a_conflict() {
        let transaction = sent();
        let one_input = block(1, 0, vec![], vec![transaction.inputs[1]]);
        let same_inputs = block(1, 0, vec![], transaction.inputs.clone());
        let mut one_announcement = same_inputs.clone();
        one_announcement.announcements = vec![transaction.announcements[0].clone()];
        let mut one_input_all_announcements = one_input.clone();
        one_input_all_announcements.announcements = transaction.announcements.clone();

        for block in [
            one_input,
            same_inputs,
            one_announcement,
            one_input_all_announcements,
        ] {
            let mut state = state_with(vec![transaction.clone()]);
            state.apply(&block);
            assert_eq!(
                Some((Outcome::Conflicted, block.id)),
                state.transactions()[0].outcome
            );
            assert!(state.reserved().is_empty());
        }
    }

    /// A block that spends none of a transaction's inputs does not decide it,
    /// even if someone copied its announcements into the block.
    #[test]
    fn copied_announcements_decide_nothing() {
        let transaction = sent();
        let mut block = block(1, 0, vec![], vec![index_set()]);
        block.announcements = transaction.announcements.clone();
        let mut state = state_with(vec![transaction.clone()]);
        state.apply(&block);
        assert_eq!(vec![None], outcomes(&state));
        assert_eq!(
            transaction.inputs.into_iter().collect::<HashSet<_>>(),
            state.reserved()
        );
    }

    /// A transaction has no outcome a millisecond before it retires, and is
    /// retired at a block with exactly the retirement's timestamp, unless that
    /// block contains it, which it may. One that does not retire never is.
    #[test]
    fn a_transaction_retires_at_its_retirement() {
        let transaction = sent();
        let mut before = block(1, 0, vec![], vec![]);
        before.timestamp = RETIREMENT - Timestamp::millis(1);
        let at = deciding(2, &transaction, Outcome::Retired);
        assert_eq!(RETIREMENT, at.timestamp);
        let mut containing = containing(2, &transaction);
        containing.timestamp = RETIREMENT;

        let mut forever = transaction.clone();
        forever.retirement = None;
        let mut state = state_with(vec![transaction, forever]);
        state.apply(&before);
        assert_eq!(vec![None, None], outcomes(&state));
        state.apply(&at);
        assert_eq!(vec![Some(Outcome::Retired), None], outcomes(&state));

        state.roll_back_to(before.id);
        state.apply(&containing);
        assert_eq!(vec![Some(Outcome::Confirmed); 2], outcomes(&state));
    }

    /// A reorganization past the block that decided a transaction reserves its
    /// inputs again, and the new branch may decide it in any way. One that
    /// leaves the block in place changes nothing.
    #[test]
    fn a_reorganization_may_turn_any_outcome_into_any_other() {
        for first in OUTCOMES {
            for second in OUTCOMES {
                let transaction = sent();
                let ancestor = block(1, 0, vec![], vec![]);
                let decided = deciding(2, &transaction, first);
                let mut state = state_with(vec![transaction.clone()]);
                state.apply(&ancestor);
                state.apply(&decided);
                state.roll_back_to(decided.id);
                assert_eq!(vec![Some(first)], outcomes(&state));

                state.roll_back_to(ancestor.id);
                assert_eq!(vec![None], outcomes(&state));
                assert_eq!(2, state.reserved().len());

                let decided = deciding(2, &transaction, second);
                state.apply(&decided);
                assert_eq!(Some((second, decided.id)), state.transactions()[0].outcome);
            }
        }
    }

    /// No later block changes an outcome, though the inputs of a retired
    /// transaction are spent again by the one that replaces it. If a
    /// reorganization then lets the retired one be confirmed after all, the
    /// replacement conflicts with it.
    #[test]
    fn a_retired_transaction_and_its_replacement_keep_apart() {
        let retired = sent();
        let mut replacement = sent();
        replacement.inputs = retired.inputs.clone();
        replacement.retirement = Some(RETIREMENT + RETIREMENT);

        let ancestor = block(1, 0, vec![], vec![]);
        let mut state = state_with(vec![retired.clone()]);
        state.apply(&ancestor);
        state.apply(&deciding(2, &retired, Outcome::Retired));
        assert!(state.reserved().is_empty());
        state.transactions.push(replacement.clone());
        state.apply(&containing(3, &replacement));
        assert_eq!(
            vec![Some(Outcome::Retired), Some(Outcome::Confirmed)],
            outcomes(&state)
        );

        state.roll_back_to(ancestor.id);
        assert_eq!(2, state.reserved().len());
        state.apply(&containing(2, &retired));
        assert_eq!(
            vec![Some(Outcome::Confirmed), Some(Outcome::Conflicted)],
            outcomes(&state)
        );
    }

    /// A scan of the chain from its start, after a reorganization deeper than
    /// the driver follows, keeps the transactions and finds their outcomes on
    /// the new chain, and the UTXOs once.
    #[test]
    fn a_new_scan_keeps_the_transactions() {
        let transactions = vec![sent(), sent(), sent()];
        let created = creating();
        let mut state = state_with(transactions.clone());
        state.apply(&created);
        state.apply(&deciding(2, &transactions[0], Outcome::Conflicted));
        state.apply(&deciding(3, &transactions[1], Outcome::Confirmed));

        let mut driver = Driver::new(state, 10);
        driver.state_mut().forget_blocks();
        driver.restart();
        assert_eq!(None, driver.tip());
        let state = driver.state_mut();
        assert!(state.utxos().is_empty());
        assert_eq!(transactions, state.transactions());

        state.apply(&created);
        state.apply(&deciding(2, &transactions[0], Outcome::Confirmed));
        assert_eq!(1, state.utxos().len());
        assert_eq!(vec![Some(Outcome::Confirmed), None, None], outcomes(state));
    }

    /// The state file keeps every submitted transaction as it was, whatever
    /// its outcome, and leaves out one that was not submitted, so that its
    /// inputs are spendable after a restart.
    #[test]
    fn submitted_transactions_survive_a_restart() {
        let mut transactions = vec![sent()];
        for outcome in OUTCOMES {
            let mut decided = sent();
            decided.outcome = Some((outcome, creating().id));
            transactions.push(decided);
        }
        let mut unsent = sent();
        unsent.submitted = false;
        let state = state_with([transactions.clone(), vec![unsent]].concat());
        assert_eq!(4, state.reserved().len());

        let path = saved_driver().1.join("account-0.json");
        save(&Driver::new(state, 10), &path, None).unwrap();
        let loaded = load(&path, None, scanner(), 10).unwrap().unwrap();
        assert_eq!(transactions, loaded.state().transactions());
        assert_eq!(2, loaded.state().reserved().len());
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
