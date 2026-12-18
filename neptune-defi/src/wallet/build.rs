//! Building the wallet's NPT transactions, sends and consolidations, as
//! primitive witnesses.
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

use std::collections::HashSet;
use std::fmt;

use neptune_consensus::consensus_rule_set::ConsensusRuleSet;
use neptune_consensus::transaction::announcement::Announcement;
use neptune_consensus::transaction::lock_script::LockScriptAndWitness;
use neptune_consensus::transaction::primitive_witness::PrimitiveWitness;
use neptune_consensus::transaction::transparent_input::TransparentInput;
use neptune_consensus::transaction::utxo::Utxo;
use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;
use neptune_mutator_set::mutator_set_accumulator::MutatorSetAccumulator;
use neptune_mutator_set::removal_record::absolute_index_set::AbsoluteIndexSet;
use neptune_primitives::block_selector::BlockSelector;
use neptune_primitives::mast_hash::MastHash;
use neptune_primitives::network::Network;
use neptune_primitives::timestamp::Timestamp;
use neptune_rpc_api::api::rpc::RpcApi;
use neptune_rpc_api::api::rpc::RpcError;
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

use super::address::LockScriptHashAddress;
use super::address::HRP_PREFIX;
use super::keys::CoinTypeNode;
use super::scan::ChangeKey;
use super::scan::Scanner;
use super::signing::MlDsaKey;
use super::state::Payment;
use super::state::WalletState;
use super::state::WalletUtxo;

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
    /// after the fee; consolidating may raise it. Unconfirmed transactions
    /// of the wallet's hold `reserved` more, which becomes spendable as their
    /// change when they are confirmed.
    Insufficient {
        payable: NativeCurrencyAmount,
        reserved: NativeCurrencyAmount,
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
            Self::Insufficient { payable, reserved } => {
                write!(
                    f,
                    "one transaction can pay at most {payable} after the fee; consolidate to pay more"
                )?;
                if *reserved > NativeCurrencyAmount::zero() {
                    write!(
                        f,
                        "; unconfirmed transactions hold {reserved} more until they are confirmed"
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
    mut spendable: Vec<&WalletUtxo>,
    amount: NativeCurrencyAmount,
    fee: Option<NativeCurrencyAmount>,
) -> Result<(Vec<&WalletUtxo>, NativeCurrencyAmount), BuildError> {
    spendable.sort_by_key(|utxo| std::cmp::Reverse(self::amount(utxo)));
    spendable.truncate(MAX_NPT_INPUTS);

    let mut total = NativeCurrencyAmount::zero();
    for (count, utxo) in spendable.iter().enumerate() {
        total += self::amount(utxo);
        let fee = fee.unwrap_or_else(|| default_fee(count + 1));
        if amount
            .checked_add(&fee)
            .is_some_and(|needed| total >= needed)
        {
            spendable.truncate(count + 1);
            return Ok((spendable, fee));
        }
    }

    let fee = fee.unwrap_or_else(|| default_fee(spendable.len()));
    let payable = total
        .checked_sub(&fee)
        .unwrap_or_else(NativeCurrencyAmount::zero);
    Err(BuildError::Insufficient {
        payable,
        reserved: NativeCurrencyAmount::zero(),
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
    network: Network,
) -> Result<PrimitiveWitness, BuildError> {
    let timestamp = Timestamp::now();
    let total = total(&payments)?;
    check_fee(fee)?;
    let reserved = state.reserved();
    let selected = select(spendable(state.utxos(), &reserved, timestamp), total, fee);
    let (inputs, fee) = match selected {
        Err(BuildError::Insufficient { payable, .. }) => {
            return Err(BuildError::Insufficient {
                payable,
                reserved: reserved_amount(state),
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
            })
        })
        .collect::<Result<_, BuildError>>()?;
    let outputs = payments
        .into_iter()
        .map(|(recipient, amount)| output(&recipient, amount))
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
    state.record(&witness.kernel, recorded);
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
    network: Network,
) -> Result<PrimitiveWitness, BuildError> {
    let timestamp = Timestamp::now();
    check_fee(fee)?;
    let reserved = state.reserved();
    let (inputs, fee) = select_consolidation(spendable(state.utxos(), &reserved, timestamp), fee)?;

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
    state.record(&witness.kernel, vec![]);
    Ok(witness)
}

/// An output of `amount` to `recipient`, and the announcement that notifies
/// it, if the output does not carry it.
fn output(recipient: &Recipient, amount: NativeCurrencyAmount) -> (TxOutput, Option<Announcement>) {
    let sender_randomness = rand::random();
    match recipient {
        Recipient::Address(address) => (
            TxOutput::onchain_native_currency(amount, sender_randomness, address.clone(), false),
            None,
        ),
        Recipient::LockScriptHash(address) => {
            let utxo = Utxo::new_native_currency(address.lock_script_hash(), amount);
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

/// An output of `amount` to `key`, the account's change key, and the
/// announcement that notifies it, if the output does not carry it.
///
/// The UTXO of an ML-DSA variant is locked by the variant's lock script and
/// announced to the key's own address, which the variant recognizes.
fn change(key: &ChangeKey, amount: NativeCurrencyAmount) -> (TxOutput, Option<Announcement>) {
    let sender_randomness = rand::random();
    match key {
        ChangeKey::Key(key) => (
            TxOutput::onchain_native_currency_as_change(
                amount,
                sender_randomness,
                key.to_address(),
            ),
            None,
        ),
        ChangeKey::MlDsa(variant) => {
            let address = variant.key().to_address();
            let utxo = Utxo::new_native_currency(variant.lock().lock_script().hash(), amount);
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

/// How each input is unlocked: by its key's own lock script and witness, or,
/// for an ML-DSA variant, by a signature of the signing key at its index.
enum Unlock {
    Key(LockScriptAndWitness),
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
    if scanner.is_ml_dsa() && signer.is_none() {
        return Err(BuildError::NoSigner);
    }
    let unlocks = inputs
        .iter()
        .map(|input| unlock(scanner, signer, &input.utxo))
        .collect::<Result<Vec<_>, _>>()?;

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
                Unlock::Key(lock_script_and_witness) => lock_script_and_witness.clone(),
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
        })?;
    let mut outputs = outputs;
    if rest > NativeCurrencyAmount::zero() {
        outputs.push(change(&scanner.change_key(), rest));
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
            .chain([Announcement::retirement(retirement(timestamp))]),
    );

    let mut witness = details.primitive_witness();
    let kernel_mast_hash = witness.kernel.mast_hash();
    for (position, unlock) in unlocks.iter().enumerate() {
        if let Unlock::Signed { variant, index } = unlock {
            witness.lock_scripts_and_witnesses[position] =
                sign(variant, signer, *index, kernel_mast_hash)?;
        }
    }
    witness
        .validate()
        .await
        .map_err(|error| BuildError::Invalid(format!("{error:?}")))?;

    Ok(witness)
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
        return Ok(Unlock::Key(key.lock_script_and_witness()));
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

/// The lustration status after the block with hash `tip`, if lustration is in
/// force there.
async fn lustration_status(
    client: &impl RpcApi,
    tip: Digest,
    network: Network,
) -> Result<Option<neptune_consensus::block::pow::LustrationStatus>, BuildError> {
    let header = client
        .get_block_header(BlockSelector::Digest(tip))
        .await?
        .header
        .ok_or_else(|| BuildError::Node(format!("no header for {}", tip.to_hex())))?;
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
    use neptune_mutator_set::removal_record::absolute_index_set::AbsoluteIndexSet;
    use neptune_primitives::block_height::BlockHeight;
    use tasm_lib::prelude::Tip5;

    use neptune_wallet::address::generation_address::GenerationSpendingKey;

    use super::*;
    use crate::chain::BlockId;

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
            Err(BuildError::Insufficient { payable: said, .. }) => assert_eq!(payable, said),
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
