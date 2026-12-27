//! Building the wallet's transactions, as primitive witnesses: sends and
//! consolidations of NPT, and the transactions that dapps ask for.
//!
//! A transaction spends the account's unspent UTXOs that are released by its
//! timestamp, at most [`MAX_NPT_INPUTS`] of them, which bounds the memory
//! that proving it takes. A send takes the largest UTXOs first; a
//! consolidation takes the smallest. The change goes to the account's change
//! key. The fee is the caller's or [`default_fee`]. The membership proofs come
//! from the node, which restores them from its archival mutator set, and the
//! witness is validated before it is returned.
//!
//! A transaction built retires between 6 and 7 hours after its timestamp: no
//! later block can confirm it, so the sender learns for certain that a
//! payment failed.
//!
//! The wallet's state records a transaction built, which reserves its inputs, so
//! that the next one spends others, until a block decides what became of the
//! transaction, or the caller releases one it will not submit.

use std::collections::HashMap;
use std::collections::HashSet;
use std::fmt;

use neptune_consensus::block::pow::LustrationStatus;
use neptune_consensus::consensus_rule_set::ConsensusRuleSet;
use neptune_consensus::transaction::announcement::Announcement;
use neptune_consensus::transaction::lock_script::LockScriptAndWitness;
use neptune_consensus::transaction::primitive_witness::PrimitiveWitness;
use neptune_consensus::transaction::transparent_input::TransparentInput;
use neptune_consensus::transaction::utxo::Coin;
use neptune_consensus::transaction::utxo::Utxo;
use neptune_consensus::type_scripts::known_type_scripts::is_known_type_script;
use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;
use neptune_consensus::type_scripts::TypeScriptAndWitness;
use neptune_mutator_set::addition_record::AdditionRecord;
use neptune_mutator_set::commit;
use neptune_mutator_set::mutator_set_accumulator::MutatorSetAccumulator;
use neptune_mutator_set::removal_record::absolute_index_set::AbsoluteIndexSet;
use neptune_primitives::block_height::BlockHeight;
use neptune_primitives::block_selector::BlockSelector;
use neptune_primitives::block_selector::BlockSelectorLiteral;
use neptune_primitives::mast_hash::MastHash;
use neptune_primitives::network::Network;
use neptune_primitives::timestamp::Timestamp;
use neptune_rpc_api::api::rpc::RpcApi;
use neptune_rpc_api::api::rpc::RpcError;
use neptune_rpc_api::model::common::RpcNativeCurrencyAmount;
use neptune_wallet::address::ReceivingAddress;
use neptune_wallet::transaction_details::TransactionDetails;
use neptune_wallet::transaction_output::TxOutput;
use neptune_wallet::unlocked_utxo::UnlockedUtxo;
use neptune_wallet::utxo_notification::UtxoNotificationMethod;
use neptune_wallet::utxo_notification::UtxoNotificationPayload;
use num_traits::CheckedAdd;
use num_traits::CheckedSub;
use num_traits::Zero;
use tasm_lib::prelude::Digest;
use tasm_lib::prelude::Tip5;
use tasm_lib::triton_vm::prelude::*;

use super::address::LockScriptHashAddress;
use super::address::HRP_PREFIX;
use super::api;
use super::daemon::by_type_script;
use super::keys::CoinTypeNode;
use super::scan::known_coins_are_valid;
use super::scan::with_known_coins;
use super::scan::ChangeKey;
use super::scan::Scanner;
use super::signing::MlDsaKey;
use super::state::Payment;
use super::state::WalletState;
use super::state::WalletUtxo;
use crate::chain::BlockId;

/// The most inputs of an NPT transaction. Proving the transaction takes more
/// memory the more inputs it has: at this many under the ML-DSA-44 lock script,
/// `Forge` takes 50 GiB.
pub const MAX_NPT_INPUTS: usize = 10;

/// How long after its timestamp a transaction retires at the earliest.
///
/// A node at `neptune-core`'s settings admits a transaction only if it retires
/// at least 4 hours and 5 minutes later, and composes with it only if it
/// retires at least 2 hours and 5 minutes later. So 6 hours leave 1 hour and 55
/// minutes to prove the transaction, and 3 hours and 55 minutes to compose with
/// it.
const MIN_LIFETIME: Timestamp = Timestamp::hours(6);

/// When a transaction with timestamp `timestamp` retires: at the first full
/// hour no less than [`MIN_LIFETIME`] after it. The hour is full so that the
/// announcement does not show when the transaction was built.
fn retirement(timestamp: Timestamp) -> Timestamp {
    let hour = Timestamp::hours(1).to_millis();
    let earliest = (timestamp + MIN_LIFETIME).to_millis();
    Timestamp::millis(earliest.div_ceil(hour) * hour)
}

/// `neptune-core`'s default `--gobbling-fraction`.
const GOBBLING_FRACTION: f64 = 0.6;

/// `neptune-core`'s default `--min-gobbling-fee`, 0.01 NPT, in nau.
fn min_gobbling_fee() -> NativeCurrencyAmount {
    NativeCurrencyAmount::coins_from_str("0.01").expect("a valid amount")
}

/// `neptune-core`'s default `--min-relay-pctx-fee-per-input`, 0.0005 NPT.
fn min_relay_fee_per_input() -> NativeCurrencyAmount {
    NativeCurrencyAmount::coins_from_str("0.0005").expect("a valid amount")
}

/// The fee of a transaction of `num_inputs` inputs, unless the caller names
/// one: the least for which an upgrader and a relaying node, at `neptune-core`'s
/// default settings, take a proof collection.
///
/// The wallet submits single proofs. At those settings a single proof is
/// relayed whatever its fee, and merged for less than this one; a composer
/// prefers a higher fee per byte, and asks 0.2 NPT to add a transaction to a
/// block it has already proven, so a transaction at this fee waits for a block
/// composed afresh.
///
/// An upgrader raises a proof collection if and only if its gobbling
/// fraction of the fee, computed in `f64`, is at least its minimum gobbling
/// fee; a node relays one if and only if the fee is at least the relay fee
/// per input times the number of inputs, and a transaction without inputs
/// pays for one. The fee is the larger of the two, the first raised past
/// any loss in the upgrader's `f64` arithmetic.
pub fn default_fee(num_inputs: usize) -> NativeCurrencyAmount {
    let min_gobbling_fee = min_gobbling_fee();

    // 0.6 is 3/5, so the exact bound is a third of five times the minimum,
    // rounded up. Each step past it adds about 2^-50 of it, above the
    // precision of an f64.
    let mut gobbling = NativeCurrencyAmount::from_nau((min_gobbling_fee.to_nau() * 5 + 2) / 3);
    while gobbling.lossy_f64_fraction_mul(GOBBLING_FRACTION) < min_gobbling_fee {
        gobbling += NativeCurrencyAmount::from_nau((gobbling.to_nau() >> 50).max(1));
    }

    let num_inputs = u32::try_from(num_inputs.max(1)).expect("few inputs");
    let relay = min_relay_fee_per_input().scalar_mul(num_inputs);

    gobbling.max(relay)
}

/// Where a payment goes. Every recipient is notified on chain.
#[derive(Debug, Clone)]
pub enum Recipient {
    /// An address of a key type `neptune-core` knows.
    Address(ReceivingAddress),

    /// A lock-script-hash address, such as the receiving address of an
    /// account of a 24-word phrase.
    LockScriptHash(LockScriptHashAddress),
}

impl Recipient {
    /// The recipient whose address for `network` is encoded as `address`.
    pub fn parse(address: &str, network: Network) -> Result<Self, String> {
        if address.starts_with(HRP_PREFIX) {
            return LockScriptHashAddress::from_bech32m(address, network)
                .map(Self::LockScriptHash)
                .map_err(|error| error.to_string());
        }
        ReceivingAddress::from_bech32m(address, network)
            .map(Self::Address)
            .map_err(|error| format!("{error:#}"))
    }

    /// The recipient's address, encoded for `network`.
    fn encode(&self, network: Network) -> Result<String, BuildError> {
        match self {
            Self::Address(address) => address
                .to_bech32m(network)
                .map_err(|error| BuildError::Invalid(format!("{error:#}"))),
            Self::LockScriptHash(address) => Ok(address.to_bech32m(network)),
        }
    }
}

/// What signs for an account of a 24-word phrase: the stored node `m/44'/C'`
/// and the account's number.
#[derive(Debug, Clone, Copy)]
pub struct Signer<'a> {
    pub node: &'a CoinTypeNode,
    pub account: u32,
}

/// Why a transaction could not be built.
#[derive(Debug)]
pub enum BuildError {
    /// The spendable UTXOs that fit in one transaction pay at most `payable`
    /// after the fee. `capped` is true if and only if more spendable UTXOs
    /// are left out because one transaction has no room for them, which
    /// consolidating fixes. Unconfirmed transactions of the wallet's hold
    /// `reserved` more, which becomes spendable as their change when they are
    /// confirmed.
    Insufficient {
        payable: NativeCurrencyAmount,
        reserved: NativeCurrencyAmount,
        capped: bool,
    },

    /// There are fewer than two spendable UTXOs to consolidate, or they do not
    /// pay the fee.
    NothingToConsolidate,

    /// An account of a 24-word phrase was given no signer.
    NoSigner,

    /// The scanner derived no key under whose lock script this UTXO is.
    UnknownLock(Digest),

    /// The node gave no membership proof of an input, or an inconsistent one.
    MembershipProof,

    /// An input is spent, or no block created it.
    NotUnspent,

    /// The node could not be read.
    Rpc(RpcError),

    /// The node is inconsistent: it said so.
    Node(String),

    /// The transaction did not validate as a primitive witness.
    Invalid(String),

    /// The payments or the fee asked for make no transaction, for the reason
    /// given.
    Unpayable(&'static str),
}

impl From<RpcError> for BuildError {
    fn from(error: RpcError) -> Self {
        Self::Rpc(error)
    }
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // Money that unconfirmed transactions hold is spendable once they
            // are confirmed, so then waiting is the remedy, and consolidating
            // is the remedy if and only if nothing is held.
            Self::Insufficient {
                payable,
                reserved,
                capped,
            } => {
                let payable = super::api::rounded(*payable);
                match capped {
                    true => write!(
                        f,
                        "one transaction can pay at most {payable} NPT after the fee; \
                         consolidate to pay more"
                    )?,
                    false => write!(f, "the account can pay at most {payable} NPT after the fee")?,
                }
                if *reserved > NativeCurrencyAmount::zero() {
                    write!(
                        f,
                        "; unconfirmed transactions hold {} NPT more, which can be paid once \
                         they are confirmed, in a block or two",
                        super::api::rounded(*reserved)
                    )?;
                }
                Ok(())
            }
            Self::NothingToConsolidate => {
                f.write_str("fewer than two spendable UTXOs, or they do not pay the fee")
            }
            Self::NoSigner => f.write_str("an account of a 24-word phrase needs its signer"),
            Self::UnknownLock(hash) => {
                write!(
                    f,
                    "no key of the wallet's has lock script hash {}",
                    hash.to_hex()
                )
            }
            Self::MembershipProof => f.write_str("the node gave no valid membership proof"),
            Self::NotUnspent => f.write_str("an input is spent, or does not exist"),
            Self::Rpc(error) => write!(f, "cannot read the node: {error}"),
            Self::Node(message) => write!(f, "the node is inconsistent: {message}"),
            Self::Invalid(message) => write!(f, "the transaction is invalid: {message}"),
            Self::Unpayable(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for BuildError {}

/// The UTXOs of `utxos` that a transaction with timestamp `timestamp` can
/// spend: those not spent, not `reserved`, and released by then.
pub fn spendable<'a>(
    utxos: &'a [WalletUtxo],
    reserved: &HashSet<AbsoluteIndexSet>,
    timestamp: Timestamp,
) -> Vec<&'a WalletUtxo> {
    utxos
        .iter()
        .filter(|utxo| {
            utxo.spent_in.is_none()
                && !reserved.contains(&utxo.absolute_index_set)
                && utxo.utxo.can_spend_at(timestamp)
        })
        .collect()
}

/// The amount of the unspent UTXOs of `state` that its unconfirmed transactions
/// hold.
fn reserved_amount(state: &WalletState) -> NativeCurrencyAmount {
    let reserved = state.reserved();
    state
        .utxos()
        .iter()
        .filter(|utxo| utxo.spent_in.is_none() && reserved.contains(&utxo.absolute_index_set))
        .map(amount)
        .sum()
}

fn amount(utxo: &WalletUtxo) -> NativeCurrencyAmount {
    utxo.utxo.get_native_currency_amount()
}

/// The inputs of a send of `amount`, and its fee: the fewest of the largest
/// of `spendable`, at most [`MAX_NPT_INPUTS`], whose total covers `amount`
/// and the fee, `fee` or else [`default_fee`] of their number.
pub fn select(
    spendable: Vec<&WalletUtxo>,
    amount: NativeCurrencyAmount,
    fee: Option<NativeCurrencyAmount>,
) -> Result<(Vec<&WalletUtxo>, NativeCurrencyAmount), BuildError> {
    cover(spendable, 0, NativeCurrencyAmount::zero(), amount, fee)
}

/// The inputs that a transaction of `num_given` inputs, which hold `total`,
/// needs besides them, as [`select`] chooses them, and its fee. There are none
/// if `total` covers `amount` and the fee.
fn cover(
    mut spendable: Vec<&WalletUtxo>,
    num_given: usize,
    mut total: NativeCurrencyAmount,
    amount: NativeCurrencyAmount,
    fee: Option<NativeCurrencyAmount>,
) -> Result<(Vec<&WalletUtxo>, NativeCurrencyAmount), BuildError> {
    spendable.sort_by_key(|utxo| std::cmp::Reverse(self::amount(utxo)));
    let room = MAX_NPT_INPUTS.saturating_sub(num_given);
    let capped = spendable.len() > room;
    spendable.truncate(room);

    for count in 0..=spendable.len() {
        if count > 0 {
            total = total
                .checked_add(&self::amount(spendable[count - 1]))
                .ok_or(BuildError::Unpayable(
                    "the inputs hold more than there can be",
                ))?;
        }
        let fee = fee.unwrap_or_else(|| default_fee(num_given + count));
        if amount
            .checked_add(&fee)
            .is_some_and(|needed| total >= needed)
        {
            spendable.truncate(count);
            return Ok((spendable, fee));
        }
    }

    let fee = fee.unwrap_or_else(|| default_fee(num_given + spendable.len()));
    let payable = total
        .checked_sub(&fee)
        .unwrap_or_else(NativeCurrencyAmount::zero);
    Err(BuildError::Insufficient {
        payable,
        reserved: NativeCurrencyAmount::zero(),
        capped,
    })
}

/// The inputs of a consolidation, and its fee: the smallest of `spendable`,
/// at most [`MAX_NPT_INPUTS`] and at least two, if their total exceeds the
/// fee, `fee` or else [`default_fee`] of their number.
pub fn select_consolidation(
    mut spendable: Vec<&WalletUtxo>,
    fee: Option<NativeCurrencyAmount>,
) -> Result<(Vec<&WalletUtxo>, NativeCurrencyAmount), BuildError> {
    spendable.sort_by_key(|utxo| amount(utxo));
    spendable.truncate(MAX_NPT_INPUTS);

    let fee = fee.unwrap_or_else(|| default_fee(spendable.len()));
    let total: NativeCurrencyAmount = spendable.iter().map(|utxo| amount(utxo)).sum();
    if spendable.len() < 2 || total <= fee {
        return Err(BuildError::NothingToConsolidate);
    }

    Ok((spendable, fee))
}

/// The sum of `payments`, if there are any and each of them, and their sum, is
/// an amount that can be paid.
fn total(
    payments: &[(Recipient, NativeCurrencyAmount)],
) -> Result<NativeCurrencyAmount, BuildError> {
    if payments.is_empty() {
        return Err(BuildError::Unpayable("there is nothing to pay"));
    }
    if !payments.iter().all(|(_, amount)| amount.is_positive()) {
        return Err(BuildError::Unpayable("a payment must be more than 0"));
    }
    payments
        .iter()
        .try_fold(NativeCurrencyAmount::zero(), |sum, (_, amount)| {
            sum.checked_add(amount)
        })
        .ok_or(BuildError::Unpayable(
            "the payments add up to more than there can be",
        ))
}

fn check_fee(fee: Option<NativeCurrencyAmount>) -> Result<(), BuildError> {
    if fee.is_some_and(|fee| fee.is_negative()) {
        return Err(BuildError::Unpayable("the fee must not be negative"));
    }
    Ok(())
}

/// A send of `payments` from the account of `state`, its inputs chosen by
/// [`select`], recorded in `state`, and signed by `signer` for an account of a 24-word
/// phrase.
pub async fn send(
    state: &mut WalletState,
    signer: Option<Signer<'_>>,
    client: &impl RpcApi,
    payments: Vec<(Recipient, NativeCurrencyAmount)>,
    fee: Option<NativeCurrencyAmount>,
    allow_lustration: bool,
    network: Network,
) -> Result<PrimitiveWitness, BuildError> {
    let timestamp = Timestamp::now();
    let total = total(&payments)?;
    check_fee(fee)?;
    let reserved = state.reserved();
    let utxos = spendable(state.utxos(), &reserved, timestamp);
    let utxos = unlustrated(utxos, allow_lustration, client, network).await?;
    let selected = select(utxos, total, fee);
    let (inputs, fee) = match selected {
        Err(BuildError::Insufficient {
            payable, capped, ..
        }) => {
            return Err(BuildError::Insufficient {
                payable,
                reserved: reserved_amount(state),
                capped,
            })
        }
        selected => selected?,
    };
    let recorded = payments
        .iter()
        .map(|(recipient, amount)| {
            Ok(Payment {
                address: recipient.encode(network)?,
                amount: *amount,
                other_coins: vec![],
            })
        })
        .collect::<Result<_, BuildError>>()?;
    let outputs = payments
        .into_iter()
        .map(|(recipient, amount)| output(&recipient, vec![Coin::new_native_currency(amount)]))
        .collect();

    let witness = build(
        state.scanner(),
        signer,
        client,
        &inputs,
        outputs,
        fee,
        timestamp,
        network,
    )
    .await?;
    let returned = returned_npt(state.scanner(), &witness);
    state.record(&witness.kernel, recorded, None, returned);
    Ok(witness)
}

/// A consolidation of the account of `state`, its inputs chosen by
/// [`select_consolidation`], recorded in `state`, paid to the account's change key
/// and signed by `signer` for an account of a 24-word phrase.
pub async fn consolidate(
    state: &mut WalletState,
    signer: Option<Signer<'_>>,
    client: &impl RpcApi,
    fee: Option<NativeCurrencyAmount>,
    allow_lustration: bool,
    network: Network,
) -> Result<PrimitiveWitness, BuildError> {
    let timestamp = Timestamp::now();
    check_fee(fee)?;
    let reserved = state.reserved();
    let utxos = spendable(state.utxos(), &reserved, timestamp);
    let utxos = unlustrated(utxos, allow_lustration, client, network).await?;
    let (inputs, fee) = select_consolidation(utxos, fee)?;

    let witness = build(
        state.scanner(),
        signer,
        client,
        &inputs,
        vec![],
        fee,
        timestamp,
        network,
    )
    .await?;
    let returned = returned_npt(state.scanner(), &witness);
    state.record(&witness.kernel, vec![], None, returned);
    Ok(witness)
}

/// A dapp's transaction that lacks the witnesses of the dapp's type
/// scripts.
#[derive(Debug, Clone)]
pub struct Draft {
    /// The primitive witness, with a placeholder for each missing witness.
    pub witness: PrimitiveWitness,

    /// The type scripts whose witnesses are missing, and their positions among
    /// the witness's type scripts.
    missing: Vec<(usize, Digest)>,
}

impl Draft {
    /// The transaction with `witnesses`, among which is one for each missing
    /// type script; validated.
    pub async fn complete(
        mut self,
        witnesses: Vec<TypeScriptAndWitness>,
    ) -> Result<PrimitiveWitness, BuildError> {
        for (position, hash) in self.missing {
            self.witness.type_scripts_and_witnesses[position] = witnesses
                .iter()
                .find(|witness| witness.program.hash() == hash)
                .cloned()
                .ok_or_else(|| {
                    BuildError::Invalid(format!("no witness for type script {}", hash.to_hex()))
                })?;
        }
        // Validation runs the lock scripts, and does not compare them with the
        // inputs' lock script hashes.
        let are_the_inputs_locks = self
            .witness
            .input_utxos
            .utxos
            .iter()
            .map(Utxo::lock_script_hash)
            .eq(self
                .witness
                .lock_scripts_and_witnesses
                .iter()
                .map(|lock| lock.program.hash()));
        if !are_the_inputs_locks {
            return Err(BuildError::Invalid(
                "a lock script is not that of its input".to_owned(),
            ));
        }
        self.witness
            .validate()
            .await
            .map_err(|error| BuildError::Invalid(format!("{error:?}")))?;
        Ok(self.witness)
    }
}

/// The UTXOs of `utxos` that a dapp whose type scripts are `type_scripts`
/// can spend at `timestamp`: those not spent, not `reserved`, released by then,
/// and that carry coins of `type_scripts` and of no other type script that
/// `neptune-core` does not know.
pub fn spendable_by_dapp<'a>(
    utxos: &'a [WalletUtxo],
    reserved: &HashSet<AbsoluteIndexSet>,
    timestamp: Timestamp,
    type_scripts: &HashSet<Digest>,
) -> Vec<&'a WalletUtxo> {
    utxos
        .iter()
        .filter(|utxo| {
            utxo.spent_in.is_none()
                && !reserved.contains(&utxo.absolute_index_set)
                && with_known_coins(&utxo.utxo).can_spend_at(timestamp)
                && utxo.other_coins().next().is_some()
                && are_of(&utxo.utxo, type_scripts)
        })
        .collect()
}

/// Whether every coin of `utxo` is of one of `type_scripts`, or of a type script
/// that `neptune-core` knows.
fn are_of(utxo: &Utxo, type_scripts: &HashSet<Digest>) -> bool {
    utxo.coins().iter().all(|coin| {
        is_known_type_script(coin.type_script_hash) || type_scripts.contains(&coin.type_script_hash)
    })
}

/// The NPT in `utxos`, if every coin of theirs is of `type_scripts` or known,
/// and their NPT, and its sum, is an amount that there can be.
fn npt_in<'a>(
    utxos: impl IntoIterator<Item = &'a Utxo>,
    type_scripts: &HashSet<Digest>,
) -> Result<NativeCurrencyAmount, BuildError> {
    let mut total = NativeCurrencyAmount::zero();
    for utxo in utxos {
        if !are_of(utxo, type_scripts) {
            return Err(BuildError::Unpayable(
                "a UTXO carries a coin whose type script the dapp did not register",
            ));
        }
        for coin in with_known_coins(utxo).coins() {
            let amount = Utxo::new(Digest::default(), vec![coin.clone()]);
            let is_valid = known_coins_are_valid(&amount)
                && !amount.get_native_currency_amount().is_negative();
            total = is_valid
                .then_some(amount.get_native_currency_amount())
                .and_then(|amount| total.checked_add(&amount))
                .ok_or(BuildError::Unpayable(
                    "a UTXO carries a malformed NPT or time-lock coin",
                ))?;
        }
    }
    Ok(total)
}

/// The transaction that the dapp `dapp`, whose type scripts are
/// `type_scripts`, asks for, recorded in `state`.
///
/// The wallet adds NPT inputs, the largest first, if those of the request do not
/// cover its outputs and the fee, and pays the rest to the account's change
/// key. It does not look at what the dapp's own coins are worth: if their
/// type script lets them, they can be lost. The summary returned shows which
/// leave the account.
pub async fn transact(
    state: &mut WalletState,
    signer: Option<Signer<'_>>,
    client: &impl RpcApi,
    dapp: String,
    request: api::TransactRequest,
    type_scripts: &HashSet<Digest>,
    network: Network,
) -> Result<(Draft, api::Summary), BuildError> {
    let timestamp = Timestamp::now();
    let fee = request.fee.map(NativeCurrencyAmount::from);
    check_fee(fee)?;

    let reserved = state.reserved();
    let by_dapp = spendable_by_dapp(state.utxos(), &reserved, timestamp, type_scripts);
    let named = request
        .inputs
        .iter()
        .map(|id| {
            by_dapp
                .iter()
                .find(|utxo| utxo.id() == *id)
                .copied()
                .ok_or_else(|| {
                    BuildError::Invalid(format!("the dapp can spend no UTXO {} now", id.to_hex()))
                })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let foreign = request
        .foreign_inputs
        .into_iter()
        .map(foreign_input)
        .collect::<Result<Vec<_>, _>>()?;

    let given: Vec<_> = named
        .iter()
        .copied()
        .chain(foreign.iter().map(|(utxo, _)| utxo))
        .collect();
    let index_sets: HashSet<_> = given.iter().map(|utxo| utxo.absolute_index_set).collect();
    if index_sets.len() != given.len() {
        return Err(BuildError::Unpayable("an input is named twice"));
    }
    if !index_sets.is_disjoint(&reserved) {
        return Err(BuildError::Unpayable(
            "another transaction of the wallet's spends an input",
        ));
    }
    if given.len() > MAX_NPT_INPUTS {
        return Err(BuildError::Unpayable("there are too many inputs"));
    }

    let mut payments = vec![];
    let mut addresses = HashMap::new();
    let mut outputs = vec![];
    for requested in request.outputs {
        outputs.push(match requested {
            api::Output::Address { address, coins } => {
                let recipient = Recipient::parse(&address, network).map_err(BuildError::Invalid)?;
                let coins: Vec<Coin> = coins.into_iter().map(Into::into).collect();
                let (output, announcement) = output(&recipient, coins);
                addresses.insert(output.addition_record(), address.clone());
                payments.push(Payment {
                    address,
                    amount: output.native_currency_amount(),
                    other_coins: output
                        .utxo()
                        .coins()
                        .iter()
                        .filter(|coin| !is_known_type_script(coin.type_script_hash))
                        .cloned()
                        .collect(),
                });
                (output, announcement)
            }
            api::Output::Change { coins } => change(
                &state.scanner().change_key(),
                coins.into_iter().map(Into::into).collect(),
            ),
            api::Output::Utxo {
                utxo,
                sender_randomness,
                receiver_digest,
            } => {
                let output = TxOutput::new(
                    utxo.into(),
                    sender_randomness,
                    receiver_digest,
                    UtxoNotificationMethod::None,
                    false,
                    false,
                );
                (output, None)
            }
        });
    }
    let output_utxos: Vec<_> = outputs.iter().map(|(output, _)| output.utxo()).collect();
    let total_in = npt_in(given.iter().map(|utxo| &utxo.utxo), type_scripts)?;
    let total_out = npt_in(&output_utxos, type_scripts)?;

    let npt = spendable(state.utxos(), &reserved, timestamp);
    let (added, fee) = match cover(npt, given.len(), total_in, total_out, fee) {
        Err(BuildError::Insufficient {
            payable, capped, ..
        }) => {
            return Err(BuildError::Insufficient {
                payable,
                reserved: reserved_amount(state),
                capped,
            })
        }
        covered => covered?,
    };
    if given.is_empty() && added.is_empty() {
        return Err(BuildError::Unpayable("a transaction needs an input"));
    }

    let own: Vec<_> = named.iter().chain(&added).copied().collect();
    let inputs = named
        .into_iter()
        .map(|utxo| (utxo, None))
        .chain(
            foreign
                .iter()
                .map(|(utxo, unlock)| (utxo, Some(unlock.clone()))),
        )
        .chain(added.into_iter().map(|utxo| (utxo, None)))
        .collect();
    let announcements = request
        .announcements
        .into_iter()
        .map(|message| Announcement::new(message.into()))
        .collect();
    let draft = assemble(
        state.scanner(),
        signer,
        client,
        inputs,
        outputs,
        announcements,
        fee,
        timestamp,
        network,
    )
    .await?;
    let foreign: Vec<_> = foreign.iter().map(|(utxo, _)| utxo).collect();
    let summary = summary(state.scanner(), &draft.witness, &own, &foreign, addresses);
    let returned = returned_npt(state.scanner(), &draft.witness);
    state.record(&draft.witness.kernel, payments, Some(dapp), returned);
    Ok((draft, summary))
}

/// The addition records of the outputs of `witness`, in their order.
fn output_records(witness: &PrimitiveWitness) -> Vec<AdditionRecord> {
    witness
        .output_utxos
        .utxos
        .iter()
        .zip(&witness.output_sender_randomnesses)
        .zip(&witness.output_receiver_digests)
        .map(|((utxo, randomness), digest)| commit(Tip5::hash(utxo), *randomness, *digest))
        .collect()
}

/// What the transaction of `witness` does to the account of `state`, which
/// built it from the account's UTXOs alone, as [`send`] and [`consolidate`] do.
/// Its first outputs pay `addresses`, in their order, as those of [`send`] do.
pub fn summarize(
    state: &WalletState,
    witness: &PrimitiveWitness,
    addresses: &[String],
) -> api::Summary {
    let spent: HashSet<_> = witness
        .kernel
        .inputs
        .iter()
        .map(|input| input.absolute_indices)
        .collect();
    let own: Vec<_> = state
        .utxos()
        .iter()
        .filter(|utxo| spent.contains(&utxo.absolute_index_set))
        .collect();
    let records = output_records(witness).into_iter();
    let addresses = records.zip(addresses.iter().cloned()).collect();
    summary(state.scanner(), witness, &own, &[], addresses)
}

/// What the transaction of `witness` does, which spends the account's UTXOs
/// `own` and the UTXOs `foreign` of others, and pays the addresses of
/// `addresses`, given by the addition records of their outputs.
///
/// An output returns to the account if and only if the account's scanner would
/// find it in a block with the transaction. So an output that merely resembles
/// the account's own, such as one that nobody notifies the account of, does not.
/// The NPT that the transaction of `witness` pays to the account of `scanner`
/// and that the account can spend at once when it is confirmed.
fn returned_npt(scanner: &Scanner, witness: &PrimitiveWitness) -> NativeCurrencyAmount {
    let records = output_records(witness);
    let returning = scanner.would_find(&witness.kernel.announcements, &records);
    let utxos = witness.output_utxos.utxos.iter().zip(&records);
    utxos
        .filter(|(utxo, record)| {
            returning.contains(record)
                && utxo
                    .coins()
                    .iter()
                    .all(|coin| is_known_type_script(coin.type_script_hash))
                && utxo.can_spend_at(witness.kernel.timestamp)
        })
        .map(|(utxo, _)| utxo.get_native_currency_amount())
        .sum()
}

fn summary(
    scanner: &Scanner,
    witness: &PrimitiveWitness,
    own: &[&WalletUtxo],
    foreign: &[&WalletUtxo],
    mut addresses: HashMap<AdditionRecord, String>,
) -> api::Summary {
    let utxos = &witness.output_utxos.utxos;
    let records = output_records(witness);
    let returning = scanner.would_find(&witness.kernel.announcements, &records);
    let others = |utxo: &Utxo| -> Vec<Coin> {
        let coins = utxo.coins().iter();
        coins
            .filter(|coin| !is_known_type_script(coin.type_script_hash))
            .cloned()
            .collect()
    };

    // Coins that the wallet cannot spend by itself at once do not count as NPT
    // it has, be they time-locked or in a UTXO with a dapp's coins.
    let spendable = |utxo: &Utxo| {
        if others(utxo).is_empty() && utxo.can_spend_at(witness.kernel.timestamp) {
            utxo.get_native_currency_amount()
        } else {
            NativeCurrencyAmount::zero()
        }
    };
    let spent: NativeCurrencyAmount = own.iter().map(|input| spendable(&input.utxo)).sum();
    let returned: Vec<_> = utxos
        .iter()
        .zip(&records)
        .filter(|(_, record)| returning.contains(record))
        .map(|(utxo, _)| utxo)
        .collect();
    let gained: NativeCurrencyAmount = returned.iter().map(|utxo| spendable(utxo)).sum();

    api::Summary {
        // Either is at most the largest amount there can be, so the difference does
        // not overflow. `checked_sub` refuses a negative one, which a withdrawal
        // has.
        net_npt: NativeCurrencyAmount::from_nau(spent.to_nau() - gained.to_nau()).into(),
        fee: witness.kernel.fee.into(),
        lustrated: lustrated(&witness.kernel.announcements),
        spent: by_type_script(own.iter().flat_map(|input| input.other_coins())),
        returned: by_type_script(
            &returned
                .iter()
                .flat_map(|utxo| others(utxo))
                .collect::<Vec<_>>(),
        ),
        outputs: utxos
            .iter()
            .zip(&records)
            .map(|(utxo, record)| api::SummaryOutput {
                amount: utxo.get_native_currency_amount().into(),
                other_coins: by_type_script(&others(utxo)),
                address: addresses.remove(record),
                release_date: utxo.release_date(),
                returns: returning.contains(record),
            })
            .collect(),
        foreign_inputs: foreign
            .iter()
            .map(|input| api::ForeignSpent {
                amount: input.utxo.get_native_currency_amount().into(),
                other_coins: by_type_script(input.other_coins()),
            })
            .collect(),
    }
}

/// The UTXO that a dapp gives as an input, and what unlocks it.
fn foreign_input(
    input: api::ForeignInput,
) -> Result<(WalletUtxo, LockScriptAndWitness), BuildError> {
    let utxo: Utxo = input.utxo.into();
    let unlock = *LockScriptAndWitness::decode(&input.lock_script_and_witness.0)
        .map_err(|error| BuildError::Invalid(format!("no lock script and witness: {error}")))?;
    if unlock.program.hash() != utxo.lock_script_hash() {
        return Err(BuildError::Unpayable(
            "an input is not locked by the lock script given for it",
        ));
    }
    let utxo = WalletUtxo {
        absolute_index_set: AbsoluteIndexSet::compute(
            Tip5::hash(&utxo),
            input.sender_randomness,
            input.receiver_preimage,
            input.aocl_leaf_index,
        ),
        utxo,
        sender_randomness: input.sender_randomness,
        receiver_preimage: input.receiver_preimage,
        is_guesser_fee: false,
        aocl_leaf_index: input.aocl_leaf_index,
        // The wallet does not read where the UTXO was found, since it keeps no
        // record of it.
        found_in: BlockId {
            height: BlockHeight::genesis(),
            hash: Digest::default(),
        },
        spent_in: None,
    };
    Ok((utxo, unlock))
}

/// An output of `coins` to `recipient`, and the announcement that notifies it,
/// if the output does not carry it.
pub(crate) fn output(recipient: &Recipient, coins: Vec<Coin>) -> (TxOutput, Option<Announcement>) {
    let sender_randomness = rand::random();
    match recipient {
        Recipient::Address(address) => (
            TxOutput::new(
                Utxo::new(address.lock_script_hash(), coins),
                sender_randomness,
                address.privacy_digest(),
                UtxoNotificationMethod::OnChain(address.clone()),
                false,
                false,
            ),
            None,
        ),
        Recipient::LockScriptHash(address) => {
            let utxo = Utxo::new(address.lock_script_hash(), coins);
            let payload = UtxoNotificationPayload::new(utxo.clone(), sender_randomness);
            let announcement = address.generate_announcement(&payload);
            let output = TxOutput::new(
                utxo,
                sender_randomness,
                address.receiver_postimage(),
                UtxoNotificationMethod::None,
                false,
                false,
            );
            (output, Some(announcement))
        }
    }
}

/// An output of `coins` to `key`, the account's change key, and the
/// announcement that notifies it, if the output does not carry it.
///
/// The UTXO of an ML-DSA variant is locked by the variant's lock script and
/// announced to the key's own address, which the variant recognizes.
fn change(key: &ChangeKey, coins: Vec<Coin>) -> (TxOutput, Option<Announcement>) {
    let sender_randomness = rand::random();
    match key {
        ChangeKey::Key(key) => {
            let address = key.to_address();
            let output = TxOutput::new(
                Utxo::new(address.lock_script_hash(), coins),
                sender_randomness,
                address.privacy_digest(),
                UtxoNotificationMethod::OnChain(address),
                true,
                true,
            );
            (output, None)
        }
        ChangeKey::MlDsa(variant) => {
            let address = variant.key().to_address();
            let utxo = Utxo::new(variant.lock().lock_script().hash(), coins);
            let payload = UtxoNotificationPayload::new(utxo.clone(), sender_randomness);
            let announcement = address.generate_announcement(payload);
            let output = TxOutput::new(
                utxo,
                sender_randomness,
                address.privacy_digest(),
                UtxoNotificationMethod::None,
                true,
                true,
            );
            (output, Some(announcement))
        }
    }
}

/// How each input is unlocked: by a lock script and witness that do not depend
/// on the transaction, its key's own or those the dapp gave, or, for an ML-DSA variant, by a signature of the signing key at its index.
enum Unlock {
    Fixed(LockScriptAndWitness),
    Signed { variant: MlDsaKey, index: u32 },
}

/// A primitive witness spending `inputs` to `outputs`, with fee `fee` and the
/// rest to the account's change key, at `timestamp`, and retiring at
/// [`retirement`] of it; validated.
#[allow(clippy::too_many_arguments)]
async fn build(
    scanner: &Scanner,
    signer: Option<Signer<'_>>,
    client: &impl RpcApi,
    inputs: &[&WalletUtxo],
    outputs: Vec<(TxOutput, Option<Announcement>)>,
    fee: NativeCurrencyAmount,
    timestamp: Timestamp,
    network: Network,
) -> Result<PrimitiveWitness, BuildError> {
    let inputs = inputs.iter().map(|input| (*input, None)).collect();
    assemble(
        scanner,
        signer,
        client,
        inputs,
        outputs,
        vec![],
        fee,
        timestamp,
        network,
    )
    .await?
    .complete(vec![])
    .await
}

/// The transaction of [`build`], not validated, and without the witnesses of
/// type scripts that `neptune-core` does not know. An input with a lock script
/// and witness is unlocked by them, and any other by the account's key. The
/// transaction carries `announcements` too.
#[allow(clippy::too_many_arguments)]
async fn assemble(
    scanner: &Scanner,
    signer: Option<Signer<'_>>,
    client: &impl RpcApi,
    inputs: Vec<(&WalletUtxo, Option<LockScriptAndWitness>)>,
    outputs: Vec<(TxOutput, Option<Announcement>)>,
    extra_announcements: Vec<Announcement>,
    fee: NativeCurrencyAmount,
    timestamp: Timestamp,
    network: Network,
) -> Result<Draft, BuildError> {
    if scanner.is_ml_dsa() && signer.is_none() {
        return Err(BuildError::NoSigner);
    }
    let unlocks = inputs
        .iter()
        .map(|(input, given)| match given {
            Some(given) => Ok(Unlock::Fixed(given.clone())),
            None => unlock(scanner, signer, &input.utxo),
        })
        .collect::<Result<Vec<_>, _>>()?;
    let inputs: Vec<_> = inputs.into_iter().map(|(input, _)| input).collect();

    let snapshot = client
        .restore_membership_proof(
            inputs
                .iter()
                .map(|input| input.absolute_index_set)
                .collect(),
        )
        .await?
        .snapshot;
    if snapshot.membership_proofs.len() != inputs.len() {
        return Err(BuildError::MembershipProof);
    }
    let lustration_status = lustration_status(client, snapshot.synced_hash, network).await?;

    // The kernel does not depend on any lock script's witness, so for a
    // signature a signature on any message stands in until the kernel is
    // known.
    let unlocked = inputs
        .iter()
        .zip(&unlocks)
        .zip(snapshot.membership_proofs)
        .map(|((input, unlock), proof)| {
            let membership_proof = proof
                .extract_ms_membership_proof(
                    input.aocl_leaf_index,
                    input.sender_randomness,
                    input.receiver_preimage,
                )
                .ok_or(BuildError::MembershipProof)?;
            let lock_script_and_witness = match unlock {
                Unlock::Fixed(lock_script_and_witness) => lock_script_and_witness.clone(),
                Unlock::Signed { variant, index } => {
                    sign(variant, signer, *index, Digest::default())?
                }
            };
            Ok(UnlockedUtxo::unlock(
                input.utxo.clone(),
                lock_script_and_witness,
                membership_proof,
            ))
        })
        .collect::<Result<Vec<_>, BuildError>>()?;

    let total_in: NativeCurrencyAmount = inputs.iter().map(|input| amount(input)).sum();
    let total_out: NativeCurrencyAmount = outputs
        .iter()
        .map(|(output, _)| output.native_currency_amount())
        .sum();
    let rest = total_in
        .checked_sub(&(total_out + fee))
        .filter(|rest| !rest.is_negative())
        .ok_or(BuildError::Insufficient {
            payable: total_in
                .checked_sub(&fee)
                .unwrap_or_else(NativeCurrencyAmount::zero),
            reserved: NativeCurrencyAmount::zero(),
            capped: false,
        })?;
    let mut outputs = outputs;
    if rest > NativeCurrencyAmount::zero() {
        outputs.push(change(
            &scanner.change_key(),
            vec![Coin::new_native_currency(rest)],
        ));
    }

    let lustrations = lustration_status
        .map(|status| {
            let transparent: Vec<_> = inputs
                .iter()
                .map(|input| TransparentInput {
                    utxo: input.utxo.clone(),
                    aocl_leaf_index: input.aocl_leaf_index,
                    sender_randomness: input.sender_randomness,
                    receiver_preimage: input.receiver_preimage,
                })
                .collect();
            Announcement::lustration_announcements(status, &transparent)
        })
        .unwrap_or_default();
    let (outputs, announcements): (Vec<_>, Vec<_>) = outputs.into_iter().unzip();
    let details = TransactionDetails::new(
        unlocked,
        outputs,
        fee,
        None,
        timestamp,
        MutatorSetAccumulator::from(snapshot.synced_mutator_set),
        network,
    )
    .with_announcements(
        lustrations
            .into_iter()
            .chain(announcements.into_iter().flatten())
            .chain(extra_announcements)
            .chain([Announcement::retirement(retirement(timestamp))]),
    );

    let placeholder = TypeScriptAndWitness::new_with_nondeterminism(
        triton_program!(halt),
        NonDeterminism::default(),
    );
    let mut witness = details
        .primitive_witness_with(|_, _, _, _| Some(placeholder.clone()))
        .expect("every type script has a witness or a placeholder");
    let are_members = witness
        .input_utxos
        .utxos
        .iter()
        .zip(&witness.input_membership_proofs)
        .all(|(utxo, proof)| {
            witness
                .mutator_set_accumulator
                .verify(Tip5::hash(utxo), proof)
        });
    if !are_members {
        return Err(BuildError::NotUnspent);
    }
    let missing = Utxo::type_script_hashes(
        witness
            .input_utxos
            .utxos
            .iter()
            .chain(&witness.output_utxos.utxos),
    )
    .into_iter()
    .enumerate()
    .filter(|(_, hash)| !is_known_type_script(*hash))
    .collect();
    let kernel_mast_hash = witness.kernel.mast_hash();
    for (position, unlock) in unlocks.iter().enumerate() {
        if let Unlock::Signed { variant, index } = unlock {
            witness.lock_scripts_and_witnesses[position] =
                sign(variant, signer, *index, kernel_mast_hash)?;
        }
    }

    Ok(Draft { witness, missing })
}

/// How the scanner's key unlocks `utxo`.
fn unlock(
    scanner: &Scanner,
    signer: Option<Signer<'_>>,
    utxo: &Utxo,
) -> Result<Unlock, BuildError> {
    let lock_script_hash = utxo.lock_script_hash();
    let (_, index, key) = scanner
        .key_for(lock_script_hash)
        .ok_or(BuildError::UnknownLock(lock_script_hash))?;
    let Some(signer) = signer.filter(|_| scanner.is_ml_dsa()) else {
        return Ok(Unlock::Fixed(key.lock_script_and_witness()));
    };

    let index = u32::try_from(index).map_err(|_| BuildError::UnknownLock(lock_script_hash))?;
    let public_key = signer
        .node
        .signing_key(signer.account, index)
        .map_err(|_| BuildError::NoSigner)?
        .public_key();
    Ok(Unlock::Signed {
        variant: MlDsaKey::new(key.clone(), &public_key),
        index,
    })
}

/// The lock script and witness of `variant` with a signature on
/// `kernel_mast_hash` by the signing key at `index`.
fn sign(
    variant: &MlDsaKey,
    signer: Option<Signer<'_>>,
    index: u32,
    kernel_mast_hash: Digest,
) -> Result<LockScriptAndWitness, BuildError> {
    let signer = signer.ok_or(BuildError::NoSigner)?;
    let signing_key = signer
        .node
        .signing_key(signer.account, index)
        .map_err(|_| BuildError::NoSigner)?;
    variant
        .lock()
        .unlock(
            &signing_key.public_key(),
            &signing_key.sign(kernel_mast_hash),
        )
        .ok_or(BuildError::NoSigner)
}

/// The UTXOs among `utxos` that a transaction may spend: all of them if
/// `allow_lustration`, and otherwise those that a transaction at the node's tip
/// may spend without lustrating them.
async fn unlustrated<'a>(
    utxos: Vec<&'a WalletUtxo>,
    allow_lustration: bool,
    client: &impl RpcApi,
    network: Network,
) -> Result<Vec<&'a WalletUtxo>, BuildError> {
    if allow_lustration {
        return Ok(utxos);
    }
    let tip = BlockSelector::Special(BlockSelectorLiteral::Tip);
    let Some(status) = status_after(client, tip, network).await? else {
        return Ok(utxos);
    };
    let needless = |utxo: &&WalletUtxo| !needs_lustration(utxo, &status);
    Ok(utxos.into_iter().filter(needless).collect())
}

/// Whether a transaction that spends `utxo` must lustrate it, given the
/// lustration status `status`: if and only if the lowest AOCL leaf index that
/// its absolute index set may stand for is at most the status's bound. This is
/// the rule of [`Announcement::lustration_announcements`].
fn needs_lustration(utxo: &WalletUtxo, status: &LustrationStatus) -> bool {
    match utxo.absolute_index_set.aocl_range() {
        Ok((lowest, _)) => lowest <= status.max_lustrating_aocl_leaf_index,
        // A set that stands for no leaf cannot be spent; counting it as one
        // that needs lustration keeps it out.
        Err(_) => true,
    }
}

/// The amounts of the inputs that the announcements `announcements` lustrate,
/// which become public.
fn lustrated(announcements: &[Announcement]) -> Vec<RpcNativeCurrencyAmount> {
    announcements
        .iter()
        .filter(|announcement| announcement.looks_like_lustration())
        .filter_map(|announcement| TransparentInput::decode(&announcement.message[1..]).ok())
        .map(|input| input.utxo.get_native_currency_amount().into())
        .collect()
}

/// The lustration status after the block with hash `tip`, if lustration is in
/// force there.
async fn lustration_status(
    client: &impl RpcApi,
    tip: Digest,
    network: Network,
) -> Result<Option<neptune_consensus::block::pow::LustrationStatus>, BuildError> {
    status_after(client, BlockSelector::Digest(tip), network).await
}

/// The lustration status after the block `block`, if lustration is in force
/// there.
async fn status_after(
    client: &impl RpcApi,
    block: BlockSelector,
    network: Network,
) -> Result<Option<neptune_consensus::block::pow::LustrationStatus>, BuildError> {
    let header = client
        .get_block_header(block)
        .await?
        .header
        .ok_or_else(|| BuildError::Node(format!("no header for {block}")))?;
    if ConsensusRuleSet::first_lustration_block(network) > header.height {
        return Ok(None);
    }
    let pow: neptune_consensus::block::block_header::BlockPow = header.pow.into();
    pow.lustration_status()
        .map(Some)
        .map_err(|error| BuildError::Node(format!("no lustration status: {error:?}")))
}

#[cfg(test)]
mod tests {
    use neptune_wallet::address::generation_address::GenerationSpendingKey;

    use super::*;

    /// A UTXO needs lustration if and only if consensus has the transaction
    /// lustrate it, and the announcement that does gives its amount back.
    #[test]
    fn lustration_is_needed_exactly_where_consensus_asks_for_it() {
        for leaf in [0, 1, 1 << 10, 1 << 20, 1 << 30] {
            let mut input = utxo(coins(3), None);
            input.aocl_leaf_index = leaf;
            input.absolute_index_set = AbsoluteIndexSet::compute(
                Tip5::hash(&input.utxo),
                input.sender_randomness,
                input.receiver_preimage,
                leaf,
            );
            let transparent = TransparentInput {
                utxo: input.utxo.clone(),
                aocl_leaf_index: leaf,
                sender_randomness: input.sender_randomness,
                receiver_preimage: input.receiver_preimage,
            };
            for bound in [0, leaf.saturating_sub(1), leaf, leaf + 1, u64::MAX] {
                let status = LustrationStatus {
                    counter: NativeCurrencyAmount::coins(1000),
                    max_lustrating_aocl_leaf_index: bound,
                };
                let announcements = Announcement::lustration_announcements(
                    status,
                    std::slice::from_ref(&transparent),
                );
                assert_eq!(
                    !announcements.is_empty(),
                    needs_lustration(&input, &status),
                    "leaf {leaf}, bound {bound}"
                );
                let expected = match announcements.is_empty() {
                    true => vec![],
                    false => vec![RpcNativeCurrencyAmount::from(NativeCurrencyAmount::coins(
                        3,
                    ))],
                };
                assert_eq!(expected, lustrated(&announcements));
            }
        }
    }

    /// An unspent UTXO of `nau` nau, released at `release` if given.
    fn utxo(nau: i128, release: Option<Timestamp>) -> WalletUtxo {
        let mut utxo =
            Utxo::new_native_currency(Digest::default(), NativeCurrencyAmount::from_nau(nau));
        if let Some(release) = release {
            utxo = utxo.with_time_lock(release);
        }
        let sender_randomness = rand::random();
        let receiver_preimage = rand::random();
        WalletUtxo {
            absolute_index_set: AbsoluteIndexSet::compute(
                Tip5::hash(&utxo),
                sender_randomness,
                receiver_preimage,
                0,
            ),
            utxo,
            sender_randomness,
            receiver_preimage,
            is_guesser_fee: false,
            aocl_leaf_index: 0,
            found_in: BlockId {
                height: BlockHeight::genesis(),
                hash: Digest::default(),
            },
            spent_in: None,
        }
    }

    fn coins(amount: i128) -> i128 {
        NativeCurrencyAmount::coins(1).to_nau() * amount
    }

    fn amounts(utxos: &[&WalletUtxo]) -> Vec<i128> {
        utxos.iter().map(|utxo| amount(utxo).to_nau()).collect()
    }

    /// A send pays at least one payment, each of more than 0, whose sum there
    /// can be, at a fee that is not negative.
    #[test]
    fn payments_that_cannot_be_made_are_refused() {
        let recipient = Recipient::Address(
            GenerationSpendingKey::derive_from_seed(rand::random())
                .to_address()
                .into(),
        );
        let total = |naus: &[i128]| {
            let payments: Vec<_> = naus
                .iter()
                .map(|nau| (recipient.clone(), NativeCurrencyAmount::from_nau(*nau)))
                .collect();
            total(&payments).ok().map(|total| total.to_nau())
        };
        let max = NativeCurrencyAmount::coins(42_000_000).to_nau();
        assert_eq!(None, total(&[]));
        assert_eq!(None, total(&[0]));
        assert_eq!(None, total(&[2, -1]));
        assert_eq!(None, total(&[max, 1]));
        assert_eq!(None, total(&[i128::MAX, i128::MAX]));
        assert_eq!(Some(1), total(&[1]));
        assert_eq!(Some(max), total(&[max - 1, 1]));

        let fee = |nau| check_fee(Some(NativeCurrencyAmount::from_nau(nau))).is_ok();
        assert!(!fee(-1));
        assert!(fee(0));
        assert!(check_fee(None).is_ok());
    }

    /// The default fee passes the upgrader's and the relaying node's
    /// thresholds at one input and at the most inputs, and is the relay fee
    /// once that is larger.
    #[test]
    fn the_default_fee_passes_both_thresholds() {
        assert_eq!(10, MAX_NPT_INPUTS);
        for num_inputs in [0, 1, MAX_NPT_INPUTS] {
            let fee = default_fee(num_inputs);
            assert!(fee.lossy_f64_fraction_mul(GOBBLING_FRACTION) >= min_gobbling_fee());
            let relay = min_relay_fee_per_input().scalar_mul(num_inputs.max(1) as u32);
            assert!(fee >= relay);
        }

        // 0.01 / 0.6 NPT exceeds 33 inputs' relay fee of 0.0165 NPT, and not
        // 34 inputs' of 0.017 NPT.
        assert!(default_fee(33) > min_relay_fee_per_input().scalar_mul(33));
        assert_eq!(min_relay_fee_per_input().scalar_mul(34), default_fee(34));
    }

    /// A transaction built at a full hour retires exactly 6 hours later, and
    /// one built a millisecond after it or before the next retires 7 hours
    /// after it.
    #[test]
    fn a_transaction_retires_at_a_full_hour() {
        let full_hour = Timestamp::hours(500_000);
        let tick = Timestamp::millis(1);
        assert_eq!(full_hour + Timestamp::hours(6), retirement(full_hour));

        let next = full_hour + Timestamp::hours(7);
        assert_eq!(next, retirement(full_hour + tick));
        assert_eq!(next, retirement(full_hour + Timestamp::hours(1) - tick));
    }

    /// A send takes the largest spendable UTXOs, as few as cover the amount
    /// and the fee of their number.
    #[test]
    fn a_send_takes_the_largest_utxos_first() {
        let utxos: Vec<_> = [1, 5, 3, 8, 2].map(|n| utxo(coins(n), None)).into();
        let (inputs, fee) = select(
            utxos.iter().collect(),
            NativeCurrencyAmount::coins(10),
            None,
        )
        .unwrap();
        assert_eq!(vec![coins(8), coins(5)], amounts(&inputs));
        assert_eq!(default_fee(2), fee);

        // A given fee replaces the default one.
        let given = NativeCurrencyAmount::coins(3);
        let (inputs, fee) = select(
            utxos.iter().collect(),
            NativeCurrencyAmount::coins(10),
            Some(given),
        )
        .unwrap();
        assert_eq!(vec![coins(8), coins(5)], amounts(&inputs));
        assert_eq!(given, fee);
        let (inputs, _) = select(
            utxos.iter().collect(),
            NativeCurrencyAmount::coins(10),
            Some(given + NativeCurrencyAmount::from_nau(1)),
        )
        .unwrap();
        assert_eq!(vec![coins(8), coins(5), coins(3)], amounts(&inputs));
    }

    /// Of more spendable UTXOs than one transaction takes, a send pays at most
    /// the largest ones' total less their fee: exactly that, and not one nau
    /// more, which it refuses, saying how much it can pay.
    #[test]
    fn a_send_beyond_the_input_cap_is_refused() {
        let utxos: Vec<_> = (1..=12).map(|n| utxo(coins(n), None)).collect();
        let largest: i128 = (3..=12).map(coins).sum();
        let payable = NativeCurrencyAmount::from_nau(largest)
            .checked_sub(&default_fee(MAX_NPT_INPUTS))
            .unwrap();

        let (inputs, _) = select(utxos.iter().collect(), payable, None).unwrap();
        assert_eq!(MAX_NPT_INPUTS, inputs.len());
        assert_eq!(largest, amounts(&inputs).iter().sum::<i128>());

        let more = payable + NativeCurrencyAmount::from_nau(1);
        match select(utxos.iter().collect(), more, None) {
            Err(BuildError::Insufficient {
                payable: said,
                capped,
                ..
            }) => {
                assert_eq!(payable, said);
                assert!(capped);
            }
            other => panic!("expected a refusal, got {other:?}"),
        }

        // Within the cap, more than there is is refused without advice to
        // consolidate.
        let few = &utxos[..3];
        match select(
            few.iter().collect(),
            NativeCurrencyAmount::from_nau(coins(100)),
            None,
        ) {
            Err(error @ BuildError::Insufficient { capped: false, .. }) => {
                assert!(!error.to_string().contains("consolidate"), "{error}");
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    /// A consolidation takes the smallest spendable UTXOs, at most as many as
    /// one transaction takes, and needs at least two that pay the fee.
    #[test]
    fn a_consolidation_takes_the_smallest_utxos() {
        let utxos: Vec<_> = (1..=12).rev().map(|n| utxo(coins(n), None)).collect();
        let (inputs, fee) = select_consolidation(utxos.iter().collect(), None).unwrap();
        let mut taken = amounts(&inputs);
        taken.sort();
        assert_eq!((1..=10).map(coins).collect::<Vec<_>>(), taken);
        assert_eq!(default_fee(MAX_NPT_INPUTS), fee);

        let one = [utxo(coins(5), None)];
        assert!(matches!(
            select_consolidation(one.iter().collect(), None),
            Err(BuildError::NothingToConsolidate)
        ));
        let dust = [utxo(1, None), utxo(1, None)];
        assert!(matches!(
            select_consolidation(dust.iter().collect(), None),
            Err(BuildError::NothingToConsolidate)
        ));
    }

    /// A spent or reserved UTXO is not spendable, and a time-locked one is
    /// after its release date and not at it.
    #[test]
    fn spent_and_locked_utxos_are_not_spendable() {
        let release = Timestamp::now();
        let mut spent = utxo(coins(1), None);
        spent.spent_in = Some(spent.found_in);
        let reserved = utxo(coins(3), None);
        let reservation = HashSet::from([reserved.absolute_index_set]);
        let utxos = [
            utxo(coins(1), None),
            spent,
            utxo(coins(2), Some(release)),
            reserved,
        ];

        let at = |timestamp| amounts(&spendable(&utxos, &reservation, timestamp));
        assert_eq!(vec![coins(1)], at(release));
        assert_eq!(vec![coins(1), coins(2)], at(release + Timestamp::millis(1)));
        assert_eq!(
            vec![coins(1), coins(3)],
            amounts(&spendable(&utxos, &HashSet::new(), release))
        );
    }
}
