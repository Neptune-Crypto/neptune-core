//! The wallet's UTXOs, kept in step with the chain by a [`Driver`], and saved
//! between runs.
//!
//! The state of one account is its UTXOs, spent and unspent, the transactions
//! it sent and what became of them, and its scanner's window. [`Accounts`] are
//! the accounts of one phrase, which one driver keeps in step. [`save`] writes
//! them and the blocks the driver applied to a file, and [`load`] reads them
//! back, so that a restarted wallet catches up from the block it applied last.
//!
//! The file reveals the accounts' balances, which transactions spend their UTXOs,
//! and whom they paid, so only the user may read it, and when the key file is encrypted,
//! the state file is encrypted too, under the key file's [`StateKey`].

use std::collections::HashMap;
use std::collections::HashSet;
use std::fmt;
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

use super::keys::CoinTypeNode;
use super::keys::SeedManager;
use super::keys::StateKey;
use super::methods::Method;
use super::prove::Kept;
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
    /// transaction that the coins' dapp asks for, since only the dapp
    /// can compute the witness that their type script takes.
    pub fn other_coins(&self) -> impl Iterator<Item = &Coin> + '_ {
        self.utxo
            .coins()
            .iter()
            .filter(|coin| !is_known_type_script(coin.type_script_hash))
    }

    /// What names the UTXO to a dapp: the hash of its absolute index set.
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

    /// What is paid besides NPT, in a dapp's transaction.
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

    /// The name of the dapp that asked for the transaction, if one did. State
    /// files written before dapps were called that call the field `contract`.
    #[serde(default, alias = "contract")]
    pub dapp: Option<String>,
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

    /// The NPT that the transaction pays to the account and that the account
    /// can spend at once when it is confirmed: neither time-locked nor beside
    /// other coins. State files from before it was recorded give 0.
    #[serde(default)]
    pub returned: NativeCurrencyAmount,

    /// The transaction as proven and last submitted, kept so that the wallet
    /// can bring it to each new tip until a block decides it. It is dropped
    /// then, to keep the state small.
    // ponytail: a reorganization that undoes the deciding block leaves the
    // transaction to a node that upgrades proofs, or to its retirement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proven: Option<Box<Kept>>,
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
    /// make `payments`, for `dapp` if a dapp asked for it, and which pays
    /// `returned` NPT back to the account, and so reserve its inputs.
    pub fn record(
        &mut self,
        kernel: &TransactionKernel,
        payments: Vec<Payment>,
        dapp: Option<String>,
        returned: NativeCurrencyAmount,
    ) {
        self.transactions.push(SentTransaction {
            returned,
            payments,
            dapp,
            fee: kernel.fee,
            timestamp: kernel.timestamp,
            inputs: inputs_of(kernel),
            announcements: kernel.announcements.clone(),
            retirement: kernel.earliest_retirement(),
            submitted: false,
            outcome: None,
            proven: None,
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

    /// Whether a UTXO was found under one of the account's keys. A
    /// reorganization that removes the UTXO does not change that.
    pub fn has_history(&self) -> bool {
        !self.used().is_empty()
    }
}

/// Gives the scanner of an account, by the account's number.
type OpenAccount = Box<dyn Fn(u32) -> Scanner + Send + Sync>;

/// One account, and the name that the user gave it.
#[derive(Debug)]
struct Account {
    label: Option<String>,
    state: WalletState,
}

/// The accounts of a phrase, numbered from 0: one for an 18-word phrase, and
/// any number for a 24-word phrase.
///
/// For a 24-word phrase the last account has no history, and every other one
/// has. The last one is scanned so that a wallet restored from its phrase finds
/// the accounts it had, and it is shown only once the user created it.
pub struct Accounts {
    accounts: Vec<Account>,

    /// None for an 18-word phrase.
    open: Option<OpenAccount>,

    /// The dapps that the user connected.
    pub connections: Vec<Connection>,
}

/// A dapp that the user connected to an account. No two have the same name
/// and account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Connection {
    /// The dapp's name. State files written before dapps were called that call
    /// the field `contract`.
    #[serde(alias = "contract")]
    pub dapp: String,
    pub account: u32,

    /// The hash of the dapp's token.
    pub token_hash: Digest,

    /// The type scripts that the dapp registered.
    pub type_scripts: Vec<Digest>,

    /// The dapp's own methods, as it registered them.
    #[serde(default)]
    pub methods: Vec<Method>,

    /// Whether the dapp's transactions need no approval.
    pub always_allowed: bool,

    /// What the dapp is for, as it registered it.
    #[serde(default)]
    pub help: Option<String>,
}

impl fmt::Debug for Accounts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Accounts")
            .field("accounts", &self.accounts)
            .finish_non_exhaustive()
    }
}

impl Accounts {
    fn with(first: Scanner, open: Option<OpenAccount>) -> Self {
        Self {
            accounts: vec![Account {
                label: None,
                state: WalletState::new(first),
            }],
            open,
            connections: vec![],
        }
    }

    /// The single account whose UTXOs `scanner` finds, such as that of an
    /// 18-word phrase.
    pub fn single(scanner: Scanner) -> Self {
        Self::with(scanner, None)
    }

    /// The accounts of the 24-word phrase with node `node`, each of which is
    /// scanned `num_future_keys` indices ahead.
    pub fn of_node(node: CoinTypeNode, num_future_keys: u64) -> Self {
        const UNLIKELY: &str = "a BIP-32 derivation fails with probability below 2^-127";
        let open: OpenAccount = Box::new(move |account| {
            let entropy = node
                .viewing_node(account)
                .expect(UNLIKELY)
                .viewing_entropy();
            let node = node.clone();
            let public_keys = Box::new(move |index: u64| {
                let index = u32::try_from(index).expect("an account has fewer than 2^31 keys");
                node.signing_key(account, index)
                    .expect(UNLIKELY)
                    .public_key()
            });
            Scanner::ml_dsa(SeedManager::viewing(entropy), public_keys, num_future_keys)
        });
        Self::with(open(0), Some(open))
    }

    /// The accounts that the user knows of, with their numbers and labels:
    /// account 0, those with a history, and those the user created.
    pub fn shown(&self) -> impl Iterator<Item = (u32, Option<&str>, &WalletState)> {
        (0..)
            .zip(&self.accounts)
            .filter(|(number, account)| {
                *number == 0 || account.label.is_some() || account.state.has_history()
            })
            .map(|(number, account)| (number, account.label.as_deref(), &account.state))
    }

    /// The state of the account `number`, if the user knows of it.
    pub fn account(&self, number: u32) -> Option<&WalletState> {
        self.shown()
            .find(|(shown, ..)| *shown == number)
            .map(|(.., state)| state)
    }

    /// The state of the account `number`, as [`Self::account`] gives it.
    pub fn account_mut(&mut self, number: u32) -> Option<&mut WalletState> {
        self.account(number)?;
        Some(&mut self.accounts[number as usize].state)
    }

    /// The state of account 0.
    pub fn first(&self) -> &WalletState {
        &self.accounts[0].state
    }

    /// The state of account 0.
    pub fn first_mut(&mut self) -> &mut WalletState {
        &mut self.accounts[0].state
    }

    /// Create the next account, with label `label`, and give its number. None
    /// if there can be none: an 18-word phrase has one account, and an account
    /// is created only once the one before it has a history, since a restored
    /// wallet would not look for it otherwise.
    pub fn create(&mut self, label: String) -> Option<u32> {
        let (number, _) = (0..).zip(&self.accounts).last()?;
        if self.account(number).is_some() {
            return None;
        }
        self.accounts[number as usize].label = Some(label);
        Some(number)
    }

    /// Name the account `number`, and tell whether the user knows of it.
    pub fn set_label(&mut self, number: u32, label: String) -> bool {
        let is_shown = self.account(number).is_some();
        if is_shown {
            self.accounts[number as usize].label = Some(label);
        }
        is_shown
    }

    /// The transaction that `id` identifies, if an account has a record of it,
    /// and the account's number.
    pub fn transaction(&self, id: Digest) -> Option<(u32, &SentTransaction)> {
        (0..)
            .zip(&self.accounts)
            .find_map(|(number, account)| Some((number, account.state.transaction(id)?)))
    }

    /// The record of the transaction with kernel `kernel`.
    pub(super) fn transaction_mut(
        &mut self,
        kernel: &TransactionKernel,
    ) -> Option<&mut SentTransaction> {
        self.accounts
            .iter_mut()
            .find_map(|account| account.state.transaction_mut(kernel))
    }

    /// The records of the transactions of all accounts.
    pub fn transactions_mut(&mut self) -> impl Iterator<Item = &mut SentTransaction> {
        let accounts = self.accounts.iter_mut();
        accounts.flat_map(|account| account.state.transactions.iter_mut())
    }

    /// Forget the transaction that `id` identifies, as [`WalletState::release`]
    /// does.
    pub fn release(&mut self, id: Digest) {
        for account in &mut self.accounts {
            account.state.release(id);
        }
    }

    /// Forget every block applied, as [`WalletState::forget_blocks`] does.
    pub fn forget_blocks(&mut self) {
        for account in &mut self.accounts {
            account.state.forget_blocks();
        }
    }

    /// Open the account after the last one, if that has a history.
    fn open_next(&mut self) {
        let has_history = self
            .accounts
            .last()
            .is_some_and(|account| account.state.has_history());
        if let Some(open) = self.open.as_ref().filter(|_| has_history) {
            let number = u32::try_from(self.accounts.len()).expect("there are few accounts");
            self.accounts.push(Account {
                label: None,
                state: WalletState::new(open(number)),
            });
        }
    }
}

impl ChainState for Accounts {
    /// An account that `block` gives a history is followed by another one, which
    /// reads `block` too.
    fn apply(&mut self, block: &ObservedBlock) {
        let mut number = 0;
        while let Some(account) = self.accounts.get_mut(number) {
            account.state.apply(block);
            number += 1;
            if number == self.accounts.len() {
                self.open_next();
            }
        }
    }

    fn roll_back_to(&mut self, ancestor: BlockId) {
        for account in &mut self.accounts {
            account.state.roll_back_to(ancestor);
        }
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
    accounts: Vec<SavedAccount>,
    #[serde(default)]
    connections: Vec<Connection>,
}

#[derive(Serialize, Deserialize)]
struct SavedAccount {
    #[serde(default)]
    label: Option<String>,
    used: Vec<(KeyType, u64)>,
    utxos: Vec<WalletUtxo>,
    transactions: Vec<SentTransaction>,
}

/// What version 1 of the state file holds: account 0, without a label. Its
/// fields are repeated here because `serde` cannot flatten a struct that holds
/// a `u128`.
#[derive(Deserialize)]
struct SavedV1 {
    applied: Vec<BlockId>,
    used: Vec<(KeyType, u64)>,
    utxos: Vec<WalletUtxo>,
    transactions: Vec<SentTransaction>,
}

/// The version of the state file that [`save`] writes.
const STATE_FILE_VERSION: u8 = 2;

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
/// The file is a version byte, 2, and a flag byte. If the flag is 0, the
/// state follows as JSON. If it is 1, a random 12-byte nonce follows, and then
/// the AES-256-GCM encryption of the JSON under `key`, with its tag, and with
/// the version and flag bytes as associated data.
///
/// The file is replaced only once the new one is on disk, so a crash leaves
/// either the old state or the new one. On Unix, once this returns without an
/// error, a power failure does not bring the old one back, and only the user
/// may read or write it.
pub fn save(driver: &Driver<Accounts>, path: &Path, key: Option<&StateKey>) -> io::Result<()> {
    let save_account = |Account { label, state }: &Account| SavedAccount {
        label: label.clone(),
        used: state.used().iter().map(|(&t, &n)| (t, n)).collect(),
        utxos: state.utxos.clone(),
        transactions: state
            .transactions
            .iter()
            .filter(|transaction| transaction.submitted)
            .cloned()
            .collect(),
    };
    let saved = Saved {
        applied: driver.applied().collect(),
        accounts: driver.state().accounts.iter().map(save_account).collect(),
        connections: driver.state().connections.clone(),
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

/// The driver whose state [`save`] wrote to `path`, or `None` if there is no
/// such file.
///
/// `key` must be the one the file was saved under, or `None` if it was saved
/// in plaintext; any other is refused, so that a state file is never read
/// with the wrong key file or replaced by a plaintext one unnoticed.
/// `accounts` must be those of the phrase whose state was saved, with no block
/// applied; their scanners continue from the saved windows.
pub fn load(
    path: &Path,
    key: Option<&StateKey>,
    mut accounts: Accounts,
    depth: usize,
) -> io::Result<Option<Driver<Accounts>>> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };

    let json = match (bytes.as_slice(), key) {
        ([1 | STATE_FILE_VERSION, STATE_FILE_PLAINTEXT, json @ ..], None) => {
            Zeroizing::new(json.to_vec())
        }
        ([1 | STATE_FILE_VERSION, STATE_FILE_ENCRYPTED, rest @ ..], Some(key))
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
        ([1 | STATE_FILE_VERSION, STATE_FILE_PLAINTEXT, ..], Some(_)) => {
            return Err(invalid(
                "the state file is not encrypted, but the key file is",
            ));
        }
        ([1 | STATE_FILE_VERSION, STATE_FILE_ENCRYPTED, ..], None) => {
            return Err(invalid(
                "the state file is encrypted, but the key file is not",
            ));
        }
        _ => return Err(invalid("not a state file of this wallet")),
    };
    let saved = if bytes[0] == 1 {
        let saved: SavedV1 = serde_json::from_slice(&json).map_err(io::Error::other)?;
        Saved {
            applied: saved.applied,
            accounts: vec![SavedAccount {
                label: None,
                used: saved.used,
                utxos: saved.utxos,
                transactions: saved.transactions,
            }],
            connections: vec![],
        }
    } else {
        serde_json::from_slice(&json).map_err(io::Error::other)?
    };

    for (number, saved) in saved.accounts.into_iter().enumerate() {
        let account = accounts
            .accounts
            .get_mut(number)
            .ok_or_else(|| invalid("the state file has more accounts than the phrase"))?;
        account.label = saved.label;
        account
            .state
            .scanner
            .resume(saved.used.into_iter().collect());
        account.state.utxos = saved.utxos;
        account.state.transactions = saved.transactions;
        accounts.open_next();
    }

    accounts.connections = saved.connections;

    Ok(Some(Driver::resume(accounts, saved.applied, depth)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet::keys::Phrase;
    use crate::wallet::keys::StoredNode;
    use crate::wallet::scan::tests::account;
    use crate::wallet::scan::tests::block;
    use crate::wallet::scan::tests::pay;
    use crate::wallet::scan::tests::pay_account;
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
            dapp: None,
            fee: NativeCurrencyAmount::from_nau(1),
            timestamp: Timestamp::default(),
            inputs: vec![index_set(), index_set()],
            announcements: vec![announcement(), announcement()],
            retirement: Some(RETIREMENT),
            submitted: true,
            outcome: None,
            returned: NativeCurrencyAmount::default(),
            proven: None,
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
        save(&Driver::new(single(state), 10), &path, None).unwrap();
        let loaded = load(&path, None, Accounts::single(scanner()), 10)
            .unwrap()
            .unwrap();
        assert_eq!(transactions, loaded.state().first().transactions());
        assert_eq!(2, loaded.state().first().reserved().len());
    }

    fn scanner() -> Scanner {
        let (seed_manager, public_keys) = account();
        Scanner::ml_dsa(seed_manager, public_keys, 3)
    }

    /// The single account whose state is `state`.
    fn single(state: WalletState) -> Accounts {
        Accounts {
            accounts: vec![Account { label: None, state }],
            open: None,
            connections: vec![],
        }
    }

    /// The state key of the stored node of `phrase`, with `password` the
    /// BIP-39 password.
    fn state_key(phrase: &str, password: &str) -> StateKey {
        let node = Phrase::parse(phrase)
            .unwrap()
            .coin_type_node(password)
            .unwrap();
        StoredNode::CoinType(node).state_key()
    }

    /// A driver that applied a block creating a UTXO and one spending it, and
    /// a fresh directory.
    fn saved_driver() -> (Driver<Accounts>, std::path::PathBuf) {
        let mut state = state();
        let created = creating();
        state.apply(&created);
        let spending = spending(&state);
        state.apply(&spending);
        let driver = Driver::resume(single(state), vec![created.id, spending.id], 10);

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

            let loaded = load(&path, key, Accounts::single(scanner()), 10)
                .unwrap()
                .unwrap();
            assert_eq!(
                driver.applied().collect::<Vec<_>>(),
                loaded.applied().collect::<Vec<_>>()
            );
            assert_eq!(
                driver.state().first().utxos(),
                loaded.state().first().utxos()
            );
            assert_eq!(driver.state().first().used(), loaded.state().first().used());
            assert_eq!(
                Some(&3),
                loaded.state().first().used().get(&KeyType::Generation)
            );
        }

        assert!(load(
            &directory.join("none.json"),
            None,
            Accounts::single(scanner()),
            10
        )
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
        let other = state_key(PHRASE, "another password");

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
                load(&encrypted, wrong, Accounts::single(scanner()), 10)
                    .unwrap_err()
                    .kind()
            );
        }
        for position in [1, 2, bytes.len() - 1] {
            let mut altered = bytes.clone();
            altered[position] ^= 1;
            std::fs::write(&encrypted, &altered).unwrap();
            assert!(load(&encrypted, Some(&key), Accounts::single(scanner()), 10).is_err());
        }

        let plaintext = directory.join("plaintext.json");
        save(&driver, &plaintext, None).unwrap();
        assert_eq!(
            io::ErrorKind::InvalidData,
            load(&plaintext, Some(&key), Accounts::single(scanner()), 10)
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

    fn accounts() -> Accounts {
        let node = Phrase::parse(PHRASE).unwrap().coin_type_node("").unwrap();
        Accounts::of_node(node, 3)
    }

    /// The number, label, window and UTXOs of every account shown.
    type Shown = Vec<(u32, Option<String>, HashMap<KeyType, u64>, Vec<WalletUtxo>)>;

    fn shown(accounts: &Accounts) -> Shown {
        accounts
            .shown()
            .map(|(number, label, state)| {
                let label = label.map(str::to_owned);
                (number, label, state.used().clone(), state.utxos().to_vec())
            })
            .collect()
    }

    /// An account of a 24-word phrase is created only after the one before it
    /// has a history. A wallet restored from the phrase finds the same accounts
    /// in one pass, without their labels, also if one block gives two accounts
    /// their first UTXOs, and a saved wallet loads with them. A reorganization
    /// rolls every account back.
    #[test]
    fn a_restored_wallet_finds_the_accounts_it_had() {
        let mut wallet = accounts();
        let numbers = |accounts: &Accounts| -> Vec<_> {
            accounts.shown().map(|(number, ..)| number).collect()
        };
        assert_eq!(vec![0], numbers(&wallet));
        assert_eq!(None, wallet.create("early".to_owned()));
        assert!(wallet.account(1).is_none() && !wallet.set_label(1, "early".to_owned()));

        let first = creating();
        wallet.apply(&first);
        assert_eq!(vec![0], numbers(&wallet));
        assert_eq!(Some(1), wallet.create("trading".to_owned()));
        assert_eq!(vec![0, 1], numbers(&wallet));
        assert_eq!(None, wallet.create("too early".to_owned()));

        // Nobody can pay account 2 yet, so nothing shows that it is scanned.
        let payments = vec![
            pay_account(1, KeyType::Generation, 0),
            pay_account(0, KeyType::ViewingAddress, 0),
        ];
        let second = block(2, 10, payments, vec![]);
        wallet.apply(&second);
        let third = block(
            3,
            20,
            vec![
                pay_account(2, KeyType::Generation, 1),
                pay_account(3, KeyType::Generation, 0),
            ],
            vec![wallet.account(1).unwrap().utxos()[0].absolute_index_set],
        );
        wallet.apply(&third);
        assert_eq!(vec![0, 1, 2, 3], numbers(&wallet));
        let utxos = |accounts: &Accounts, number| {
            let state = accounts.account(number).unwrap();
            state
                .utxos()
                .iter()
                .map(|utxo| utxo.aocl_leaf_index)
                .collect::<Vec<_>>()
        };
        assert_eq!(vec![0, 11], utxos(&wallet, 0));
        assert_eq!(vec![10], utxos(&wallet, 1));
        assert_eq!(vec![20], utxos(&wallet, 2));
        assert_eq!(vec![21], utxos(&wallet, 3));
        assert_eq!(
            Some(third.id),
            wallet.account(1).unwrap().utxos()[0].spent_in
        );

        let mut restored = accounts();
        for block in [&first, &second, &third] {
            restored.apply(block);
        }
        let without_labels: Shown = shown(&wallet)
            .into_iter()
            .map(|(number, _, used, utxos)| (number, None, used, utxos))
            .collect();
        assert_eq!(without_labels, shown(&restored));

        let path = std::env::temp_dir().join(format!("{:016x}", rand::random::<u64>()));
        let applied = vec![first.id, second.id, third.id];
        let driver = Driver::resume(wallet, applied, 10);
        save(&driver, &path, None).unwrap();
        let mut loaded = load(&path, None, accounts(), 10).unwrap().unwrap();
        assert_eq!(shown(driver.state()), shown(loaded.state()));
        assert_eq!(Some("trading"), loaded.state().shown().nth(1).unwrap().1);
        assert_eq!(Some(4), loaded.state_mut().create("next".to_owned()));
        // The state of several accounts is not that of an 18-word phrase.
        assert!(load(&path, None, Accounts::single(scanner()), 10).is_err());
        std::fs::remove_file(&path).unwrap();

        let wallet = loaded.state_mut();
        wallet.roll_back_to(first.id);
        assert_eq!(vec![0], utxos(wallet, 0));
        for number in 1..=3 {
            assert!(utxos(wallet, number).is_empty());
        }
    }

    /// An 18-word phrase has one account, whatever it received.
    #[test]
    fn an_18_word_phrase_has_one_account() {
        let mut single = Accounts::single(scanner());
        single.apply(&creating());
        assert!(single.first().has_history());
        assert_eq!(None, single.create("second".to_owned()));
        assert_eq!(1, single.shown().count());
    }

    /// A state file that calls a dapp's name `contract`, as they did before
    /// dapps were called that, that has the server of a dapp, as they did while
    /// dapps had servers, and that has only the names of the methods that read, loads with the names of its connections and of its
    /// transactions' dapps.
    #[test]
    fn a_state_file_with_the_old_fields_opens() {
        let transaction = SentTransaction {
            dapp: Some("sofun".to_owned()),
            ..sent()
        };
        let mut accounts = single(state_with(vec![transaction.clone()]));
        let connection = Connection {
            dapp: "sofun".to_owned(),
            account: 0,
            token_hash: Digest::default(),
            type_scripts: vec![],
            methods: vec![],
            always_allowed: true,
            help: None,
        };
        accounts.connections.push(connection.clone());

        let (_, directory) = saved_driver();
        let path = directory.join("old-field-name");
        save(&Driver::resume(accounts, vec![], 10), &path, None).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let (header, json) = bytes.split_at(2);
        let json = std::str::from_utf8(json).unwrap();
        assert_eq!(2, json.matches(r#""dapp":"#).count());
        let old = json.replace(r#""dapp":"#, r#""contract":"#).replace(
            r#""methods":[],"always_allowed":"#,
            r#""server":{"port":9804,"token":"a"},"read_methods":["b"],"always_allowed":"#,
        );
        assert!(old.contains("9804"));
        std::fs::write(&path, [header, old.as_bytes()].concat()).unwrap();

        let loaded = load(&path, None, Accounts::single(scanner()), 10)
            .unwrap()
            .unwrap();
        assert_eq!(vec![connection], loaded.state().connections);
        assert_eq!([transaction], loaded.state().first().transactions());
    }

    /// A state file of version 1, which held one account, loads as account 0,
    /// in plaintext and encrypted alike.
    #[test]
    fn a_state_file_of_version_1_loads_as_account_0() {
        let (driver, directory) = saved_driver();
        let state = driver.state().first();
        let applied: Vec<_> = driver.applied().collect();
        let used: Vec<_> = state.used().iter().collect();
        let json = serde_json::to_vec(&serde_json::json!({
            "applied": applied,
            "used": used,
            "utxos": state.utxos(),
            "transactions": [],
        }))
        .unwrap();

        let key = state_key(PHRASE, "");
        let header = [1, STATE_FILE_ENCRYPTED];
        let nonce = [7; STATE_FILE_NONCE_LEN];
        let payload = Payload {
            msg: &json,
            aad: &header,
        };
        let ciphertext = key
            .cipher()
            .encrypt(Nonce::from_slice(&nonce), payload)
            .unwrap();
        let encrypted = [&header[..], &nonce, &ciphertext].concat();
        let plaintext = [&[1, STATE_FILE_PLAINTEXT][..], &json].concat();

        let path = directory.join("version-1");
        for (bytes, key) in [(plaintext, None), (encrypted, Some(&key))] {
            std::fs::write(&path, bytes).unwrap();
            let mut loaded = load(&path, key, accounts(), 10).unwrap().unwrap();
            assert_eq!(applied, loaded.applied().collect::<Vec<_>>());
            assert_eq!(state.utxos(), loaded.state().first().utxos());
            assert_eq!(state.used(), loaded.state().first().used());
            assert_eq!(Some(1), loaded.state_mut().create("second".to_owned()));
        }
    }
}
