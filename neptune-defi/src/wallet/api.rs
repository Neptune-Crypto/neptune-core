//! The JSON-RPC interface of `neptune-defi-wallet`: where it is served, and the
//! parameters and results of its methods.
//!
//! The user's client connects over TCP and proves that it knows the cookie of
//! `neptune-defi-wallet`, as [`UserClient`](super::client::UserClient) does. It
//! then sends JSON-RPC requests, one per line, that call the methods `defi_*`. As
//! in `neptune-core`'s interface, the parameters are an array or an object, and
//! an amount is a string that counts nau. Where a method takes an account,
//! account 0 is the default.
//!
//! If [`Status::needs_password`], what spends, or lets a dapp spend, is called
//! through `defi_withPassword`, which takes a proof that the user typed the
//! password. The password itself is never sent.
//!
//! A dapp calls the methods `dapp_*`, which concern the account it is connected
//! to, not here but through `neptune-defi`, in a
//! [session](super::session::DappSession). The user's client reaches a dapp's own
//! methods with `defi_askDapp`.

use std::fmt;
use std::path::Path;
use std::path::PathBuf;

use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;
use neptune_primitives::data_directory::DataDirectory;
use neptune_primitives::network::Network;
use neptune_primitives::timestamp::Timestamp;
use neptune_rpc_api::model::common::RpcBFieldElements;
use neptune_rpc_api::model::common::RpcNativeCurrencyAmount;
use neptune_rpc_api::model::wallet::transaction::RpcCoin;
use neptune_rpc_api::model::wallet::transaction::RpcUtxo;
use serde::Deserialize;
use serde::Serialize;
use serde_json::Value;
use tasm_lib::prelude::Digest;

use super::methods::Method;

use super::keys::KEY_FILE_SALT_LEN;
use crate::chain::BlockId;
use crate::plugin::bytes_hex;
use crate::plugin::Nonce;
use crate::plugin::Proof;

/// The port on 127.0.0.1 where the wallet serves its interface unless told
/// otherwise, the first one after `neptune-defi`'s.
pub const DEFAULT_PORT: u16 = 9803;

/// The number of UTXOs, and of transactions, on one page of the history.
pub const PAGE_SIZE: usize = 100;

/// The directory of the wallet's files, in `neptune-core`'s data directory for
/// the network it runs on.
pub fn wallet_directory(data_directory: &DataDirectory) -> PathBuf {
    data_directory.root_dir_path().join("defi-wallet")
}

/// The file that holds the cookie that a user's client proves to know, as 32
/// bytes. `neptune-defi-wallet` writes a new one at every start, and only the
/// user can read it.
pub fn cookie_path(data_directory: &DataDirectory) -> PathBuf {
    wallet_directory(data_directory).join(".cookie")
}

/// The file that holds the token of the dapp `dapp` connected to the
/// account `account`, as 32 bytes, in the wallet's directory `directory`. Only
/// the user can read it.
pub fn token_path(directory: &Path, dapp: &str, account: u32) -> PathBuf {
    directory.join("dapps").join(format!("{account}-{dapp}"))
}

/// The amount of coins that the user typed, for command-line clients.
pub fn parse_amount(typed: &str) -> Result<NativeCurrencyAmount, String> {
    if !typed.contains(|character: char| character.is_ascii_digit()) {
        return Err("not an amount".to_owned());
    }
    NativeCurrencyAmount::coins_from_str(typed).map_err(|error| error.to_string())
}

/// The number from 0 to 1 that the user typed, for command-line programs.
pub fn parse_fraction(typed: &str) -> Result<f64, String> {
    typed
        .parse()
        .ok()
        .filter(|fraction| (0.0..=1.0).contains(fraction))
        .ok_or_else(|| "not a number from 0 to 1".to_owned())
}

/// `amount` in coins, to 8 decimals as neptune-core shows it, without trailing
/// zeros. It is exact if and only if no nau is in a later decimal; a coinbase
/// reward and the default fee are not round in decimals, and a person reads 8
/// decimals more easily than 30.
pub fn rounded(amount: NativeCurrencyAmount) -> String {
    amount
        .to_string()
        .trim_end_matches('0')
        .trim_end_matches('.')
        .to_owned()
}

/// `amount` in coins, exact to the last nau, without trailing zeros.
pub fn exact(amount: NativeCurrencyAmount) -> String {
    let digits = amount.display_lossless();
    digits
        .trim_end_matches('0')
        .trim_end_matches('.')
        .to_owned()
}

/// The result of `defi_passwordNonce`: what a client needs to prove that the user
/// typed the password, as [`approval`](super::approval) describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordNonce {
    /// 32 bytes in hex, for one proof.
    #[serde(with = "bytes_hex")]
    pub nonce: Nonce,

    /// The key file's salt, 16 bytes in hex.
    #[serde(with = "bytes_hex")]
    pub salt: [u8; KEY_FILE_SALT_LEN],
    pub rounds: u32,
}

/// The parameters of `defi_withPassword`, whose result is that of `method`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithPasswordRequest {
    /// The nonce that `defi_passwordNonce` gave.
    #[serde(with = "bytes_hex")]
    pub nonce: Nonce,
    pub method: String,

    /// The parameters of `method`, as JSON in a string.
    pub params: String,

    #[serde(with = "bytes_hex")]
    pub proof: Proof,
}

/// How old the node's tip may be for the wallet to be ready: about 15 times the
/// time between blocks.
pub const READY_TIP_AGE: Timestamp = Timestamp::hours(2);

/// Whether a wallet is ready, as [`Status::ready`] says, or the first reason why
/// it is not. In JSON each is the words that a client shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Readiness {
    #[serde(rename = "yes")]
    Ready,
    #[serde(rename = "no: catching up with the node")]
    CatchingUp,
    #[serde(rename = "no: the node does not answer")]
    NodeSilent,
    #[serde(rename = "no: the node does not list peers")]
    PeersUnknown,
    #[serde(rename = "no: the node has no peers")]
    NoPeers,
    #[serde(rename = "no: a peer has a higher tip")]
    PeerAhead,
    #[serde(rename = "no: the tip is over two hours old")]
    OldTip,
}

/// Whether a wallet is ready: it has caught up (`is_synced`), the node, whose tip
/// is at `node_height` and was made at `tip_time`, has a peer, no peer claims a
/// higher tip, and the tip is younger than [`READY_TIP_AGE`] at `now`.
pub fn readiness(
    is_synced: bool,
    node_height: Option<u64>,
    peers: Option<&[Peer]>,
    tip_time: Option<Timestamp>,
    now: Timestamp,
) -> Readiness {
    let (Some(node_height), Some(tip_time)) = (node_height, tip_time) else {
        return Readiness::NodeSilent;
    };
    match peers {
        _ if !is_synced => Readiness::CatchingUp,
        None => Readiness::PeersUnknown,
        Some([]) => Readiness::NoPeers,
        Some(peers) if peers.iter().any(|peer| peer.height > node_height) => Readiness::PeerAhead,
        Some(_) if now >= tip_time + READY_TIP_AGE => Readiness::OldTip,
        Some(_) => Readiness::Ready,
    }
}

/// The result of `defi_status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    /// Whether the wallet has caught up, the node has a peer, no peer is
    /// ahead, and the node's tip is younger than [`READY_TIP_AGE`]: if so,
    /// what the wallet shows is likely what the network agrees on.
    pub ready: Readiness,

    pub network: Network,

    /// The block the wallet applied last, if it applied any.
    pub block: Option<BlockId>,

    /// The height of the node's tip, if the node answers.
    pub node_height: Option<u64>,

    /// When the node's tip was made, if the node answers.
    pub tip_time: Option<Timestamp>,

    /// The node's peers, or `None` if the node does not list them.
    pub peers: Option<Vec<Peer>>,

    /// Whether the wallet has caught up with the node. While it has not, the
    /// balance is not up to date and the wallet builds no transaction.
    pub is_synced: bool,

    /// Whether `defi_send`, `defi_consolidate`, `defi_approve`, and
    /// `defi_alwaysAllow` if it allows, are called through `defi_withPassword`.
    /// They are if and only if the key file is encrypted.
    pub needs_password: bool,
}

/// A peer of the node, in the result of `defi_status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Peer {
    /// Where the peer accepts connections, if it does, and otherwise the
    /// address of its connection.
    pub address: String,

    /// The height of the block that the peer last claimed as its tip. The claim
    /// is not checked.
    pub height: u64,

    /// Whether the peer connected to the node, rather than the other way.
    pub inbound: bool,

    /// The version of `neptune-core` that the peer reports.
    pub version: String,
}

/// The parameters of `defi_dial`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DialRequest {
    /// A multiaddress, such as `/ip4/1.2.3.4/tcp/9798`.
    pub address: String,
}

/// One entry of the result of `defi_accounts`, the accounts that have a history
/// or that the user created, and account 0.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Account {
    pub account: u32,

    /// The name that the user gave the account. It is not on the chain, so a
    /// wallet restored from its phrase does not have it.
    pub label: Option<String>,

    /// The NPT that transactions can spend now.
    pub available: RpcNativeCurrencyAmount,
}

/// The parameters of `defi_createAccount`, whose result is a [`CreatedAccount`].
/// It is refused for an 18-word phrase, which has one account, and until the
/// last account has a history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateAccountRequest {
    pub label: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatedAccount {
    pub account: u32,
}

/// The parameters of `defi_labelAccount`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LabelAccountRequest {
    pub account: u32,
    pub label: String,
}

/// The parameters of `defi_balance` and of `defi_receivingAddress`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccountRequest {
    #[serde(default)]
    pub account: u32,
}

/// The result of `defi_balance`: what the account holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Balance {
    /// The smaller of what the account could spend before its transactions
    /// that no block decided, and what it can spend once they are confirmed,
    /// their change included. Until then, the change cannot be spent.
    pub available: RpcNativeCurrencyAmount,

    /// What the account's transactions that no block decided pay it beyond
    /// what they spend of it, as a withdrawal does. The wallet knows only its
    /// own transactions: a payment from someone else counts once a block
    /// confirms it.
    pub unconfirmed: RpcNativeCurrencyAmount,

    /// What is the account's but can be spent only under a condition: NPT
    /// until its release date, NPT beside other coins only by their dapp, and
    /// what the connected dapps say they hold for the account.
    pub constrained: Vec<Constrained>,

    /// The coins of type scripts that `neptune-core` does not know and that no
    /// connected dapp describes, by type script. A dapp that describes its
    /// coins reports them under `constrained`.
    pub other_coins: Vec<OtherCoins>,
}

/// The coins of one type script.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OtherCoins {
    pub type_script_hash: Digest,

    /// The state of each coin. What it means, such as an amount, only the type
    /// script's dapp can tell.
    pub states: Vec<RpcBFieldElements>,

    /// What the coins are, in the words of the type script's dapp, such as
    /// "12.5 vNPT"; none if no dapp that answers requests registered it.
    #[serde(default)]
    pub description: Option<String>,
}

/// The result of `defi_receivingAddress`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Receive {
    pub address: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Payment {
    pub address: String,
    pub amount: RpcNativeCurrencyAmount,
}

/// The parameters of `defi_send`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SendRequest {
    pub payments: Vec<Payment>,

    /// The fee, or none for the default one.
    #[serde(default)]
    pub fee: Option<RpcNativeCurrencyAmount>,

    /// The account that pays, and receives the change.
    #[serde(default)]
    pub account: u32,

    /// Whether to return the transaction's [`Summary`] in place of sending it,
    /// so that the user can see what it does first.
    #[serde(default)]
    pub preview: bool,

    /// Whether the transaction may spend inputs that it must lustrate, which
    /// makes their amounts public.
    #[serde(default = "yes")]
    pub allow_lustration: bool,
}

fn yes() -> bool {
    true
}

/// The parameters of `defi_consolidate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConsolidateRequest {
    /// The fee, or none for the default one.
    #[serde(default)]
    pub fee: Option<RpcNativeCurrencyAmount>,

    #[serde(default)]
    pub account: u32,

    /// Whether to return the transaction's [`Summary`] in place of sending it.
    #[serde(default)]
    pub preview: bool,

    /// Whether the transaction may spend inputs that it must lustrate.
    #[serde(default = "yes")]
    pub allow_lustration: bool,
}

/// The result of `defi_send`, of `defi_consolidate` and of `defi_approve`: a
/// transaction that the wallet built, and will prove and submit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Sent {
    pub id: Digest,
    pub fee: RpcNativeCurrencyAmount,

    /// When the transaction retires. No block with a later timestamp may
    /// contain it.
    pub retirement: Option<Timestamp>,
}

/// The parameters of `defi_cancel` and of `dapp_cancel`, and of
/// `dapp_transaction`, whose result is a [`TransactionStatus`]. A dapp
/// names one of its own transactions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IdRequest {
    pub id: Digest,
}

/// The parameters of `defi_transaction`, whose result is a [`Transaction`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TransactionRequest {
    pub id: Digest,
    #[serde(default)]
    pub account: u32,
}

/// The parameters of `defi_history`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HistoryRequest {
    /// Which [`PAGE_SIZE`] entries of either list to return; 0 for the newest.
    #[serde(default)]
    pub page: usize,

    #[serde(default)]
    pub account: u32,
}

/// The result of `defi_history`: two lists, each with the newest entry first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct History {
    pub received: Vec<Received>,
    pub transactions: Vec<Transaction>,
}

/// A UTXO that the wallet received.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Received {
    /// The NPT that the UTXO holds.
    pub amount: RpcNativeCurrencyAmount,

    /// The UTXO's coins of type scripts that `neptune-core` does not know.
    pub other_coins: Vec<OtherCoins>,

    /// The block that created the UTXO.
    pub block: BlockId,

    /// The block that spent the UTXO, if one did.
    pub spent_in: Option<BlockId>,

    /// When the UTXO's time lock releases it, if it has one.
    pub release_date: Option<Timestamp>,

    /// Whether the UTXO is what one of the wallet's transactions paid back to
    /// the wallet. The wallet knows it only of transactions it has a record of.
    pub is_change: bool,
}

/// A transaction that the wallet built.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Transaction {
    pub id: Digest,

    /// The payments asked for; none for a consolidation.
    pub payments: Vec<Paid>,

    /// The NPT of all payments, as [`paid`] gives it.
    pub paid: RpcNativeCurrencyAmount,

    /// The payments' addresses, as [`recipients`] gives them.
    pub to: String,

    /// The name of the dapp that asked for the transaction, if one did.
    pub dapp: Option<String>,
    pub fee: RpcNativeCurrencyAmount,
    pub timestamp: Timestamp,
    pub retirement: Option<Timestamp>,
    pub status: TransactionStatus,
}

/// The NPT of all of `payments`.
pub fn paid(payments: &[Paid]) -> RpcNativeCurrencyAmount {
    let amounts = payments
        .iter()
        .map(|payment| NativeCurrencyAmount::from(payment.amount));
    amounts.sum::<NativeCurrencyAmount>().into()
}

/// The addresses of `payments`, each by its two ends, for a line of a table.
pub fn recipients(payments: &[Paid]) -> String {
    let addresses = payments.iter().map(|payment| shortened(&payment.address));
    addresses.collect::<Vec<_>>().join(", ")
}

/// `address` by its first 12 and last 6 characters.
fn shortened(address: &str) -> String {
    let characters: Vec<char> = address.chars().collect();
    if characters.len() <= 21 {
        return address.to_owned();
    }
    let head: String = characters[..12].iter().collect();
    let tail: String = characters[characters.len() - 6..].iter().collect();
    format!("{head}...{tail}")
}

/// A payment that the wallet made.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Paid {
    pub address: String,
    pub amount: RpcNativeCurrencyAmount,

    /// What was paid besides NPT.
    pub other_coins: Vec<OtherCoins>,
}

/// How far a transaction is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "state")]
pub enum TransactionStatus {
    /// It waits for the witnesses of its dapp's type scripts.
    Drafted,

    /// It waits for the user to approve it.
    WaitingForApproval,

    /// It waits until the transactions before it are proven.
    Queued,

    /// It is being proven.
    Proving,

    /// A node has it, or may have it, and no block decided it yet.
    Submitted,

    /// The block contains it.
    Confirmed { block: BlockId },

    /// The block spends an input of it without containing it.
    Conflicted { block: BlockId },

    /// The block's timestamp reached its retirement.
    Retired { block: BlockId },

    /// It was not sent, for the reason given, and its inputs are available
    /// again. The wallet forgets it when it stops.
    Failed { reason: String },
}

/// The parameters of `defi_connect` and of `defi_disconnect`.
///
/// Disconnecting deletes the dapp's token, and drops those of its
/// transactions that were not submitted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConnectionRequest {
    /// The dapp's name, as its documentation gives it, of lowercase letters,
    /// digits and hyphens.
    pub dapp: String,

    /// The account that the dapp may use.
    #[serde(default)]
    pub account: u32,
}

/// The result of `defi_connect`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Connected {
    /// The file that holds the dapp's token, as [`token_path`] gives it.
    pub token_file: PathBuf,
}

/// The parameters of `defi_askDapp`, whose result is that of the dapp's method
/// `method`. The dapp must be running, as the plugin of its name.
///
/// If the user always allows the dapp, a call may spend without an approval, so it
/// takes the password, unless the dapp registered `method` as one that
/// [only reads](Method::only_reads).
/// Without the password the call fails with the code
/// [`PASSWORD_NEEDED`](super::daemon::Failure::PASSWORD_NEEDED), and the dapp is
/// not asked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskDappRequest {
    pub dapp: String,

    /// The account that the dapp is connected to, and that the call is about.
    #[serde(default)]
    pub account: u32,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

/// The result of a dapp's method that asks for a transaction, the one that the dapp
/// asked for. It waits for the user's approval unless the user always allows the
/// dapp.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Asked {
    pub id: Digest,
}

/// An amount that the account holds under a condition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Constrained {
    pub amount: RpcNativeCurrencyAmount,

    /// The coin and the condition, such as "NPT time-locked; the first is
    /// released 2030-01-01 00:00", in the words of `neptune-defi-wallet` or
    /// of a dapp.
    pub what: String,
}

/// The parameters of `dapp_describe`, a method that `neptune-defi-wallet` calls on
/// the dapps. The result is a list of as many descriptions, each a string or null.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DescribeRequest {
    pub coins: Vec<OtherCoins>,
}

/// The parameters of `defi_alwaysAllow`, which says whether the wallet proves a
/// dapp's transactions without the user's approval. Transactions that wait
/// for approval already go on waiting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AlwaysAllowRequest {
    pub dapp: String,
    pub account: u32,
    pub allow: bool,
}

/// One entry of the result of `defi_connections`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectedDapp {
    pub dapp: String,
    pub account: u32,
    pub type_scripts: Vec<Digest>,

    /// The dapp's own methods, in its words.
    pub methods: Vec<Method>,
    pub always_allowed: bool,

    /// What the dapp is for, in its words.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub help: Option<String>,
}

/// One entry of the result of `defi_pending`, the dapps' transactions that
/// wait for the user's approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Pending {
    pub id: Digest,

    /// The MAST hash of the transaction's kernel, which an approval names.
    pub mast_hash: Digest,
    pub dapp: String,
    pub account: u32,

    /// When the wallet drops the transaction.
    pub expires: Timestamp,

    /// What the transaction does, which the wallet computed.
    pub summary: Summary,

    /// What the dapp says the transaction is for. The wallet cannot check
    /// it.
    pub note: Option<String>,
}

/// What a transaction does to an account. The descriptions of coins in it are in
/// the words of the dapp that registered their type scripts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    /// By how much the transaction lowers the NPT that the account can spend,
    /// the fee included. It is negative if the account gains.
    pub net_npt: RpcNativeCurrencyAmount,
    pub fee: RpcNativeCurrencyAmount,

    /// The amounts of the inputs that the transaction lustrates, which become
    /// public. Consensus asks for it of inputs older than a bound.
    #[serde(default)]
    pub lustrated: Vec<RpcNativeCurrencyAmount>,

    /// The account's coins besides NPT that are spent, and those that return.
    pub spent: Vec<OtherCoins>,
    pub returned: Vec<OtherCoins>,

    pub outputs: Vec<SummaryOutput>,

    /// The inputs that are not the account's.
    pub foreign_inputs: Vec<ForeignSpent>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SummaryOutput {
    pub amount: RpcNativeCurrencyAmount,
    pub other_coins: Vec<OtherCoins>,

    /// The address the output pays, if the wallet made it from one.
    pub address: Option<String>,
    pub release_date: Option<Timestamp>,

    /// Whether the account will find the output.
    pub returns: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ForeignSpent {
    pub amount: RpcNativeCurrencyAmount,
    pub other_coins: Vec<OtherCoins>,
}

/// The parameters of `defi_approve`, whose result is a [`Sent`]. The user rejects
/// a transaction with `defi_cancel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApproveRequest {
    pub id: Digest,

    /// The MAST hash of the transaction the user saw. Two transactions with the
    /// same id can differ in their outputs, but not if they have the same MAST
    /// hash.
    pub mast_hash: Digest,
}

/// The parameters of `dapp_register`, which replaces what the dapp
/// registered before under its connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegisterRequest {
    /// The dapp's name, which must be the one it was connected under.
    pub dapp: String,

    /// The type scripts whose coins are the dapp's.
    pub type_scripts: Vec<Digest>,

    /// The dapp's own methods, for the user's clients to offer.
    #[serde(default)]
    pub methods: Vec<Method>,

    /// What the dapp is for, in one line, which clients show on its screen.
    #[serde(default)]
    pub help: Option<String>,
}

/// The version of the interface between dapps and `neptune-defi-wallet`: the
/// sessions, the methods `dapp_*` and the descriptions of methods. A change
/// that a dapp written for an earlier version may not survive raises it.
pub const DAPP_API_VERSION: u32 = 1;

/// The result of `dapp_register`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Registered {
    pub account: u32,
    pub network: Network,

    /// [`DAPP_API_VERSION`]. Absent from the answers of earlier wallets, which
    /// spoke version 1.
    #[serde(default = "first_version")]
    pub api_version: u32,
}

fn first_version() -> u32 {
    1
}

/// One entry of the result of `dapp_utxos`, the UTXOs that the dapp can
/// spend now: those that carry coins of type scripts that it registered, and of
/// no other dapp's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DappUtxo {
    pub id: Digest,

    /// All the UTXO's coins, NPT among them.
    pub coins: Vec<RpcCoin>,
}

/// The parameters of `dapp_transact`: a transaction to which the wallet adds
/// NPT inputs, if it needs any, and the rest of the NPT as an output to itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TransactRequest {
    /// The wallet's UTXOs to spend, by the ids that `dapp_utxos` gives.
    #[serde(default)]
    pub inputs: Vec<Digest>,

    /// UTXOs to spend that are not the wallet's.
    #[serde(default)]
    pub foreign_inputs: Vec<ForeignInput>,

    /// The transaction's first outputs, in this order.
    #[serde(default)]
    pub outputs: Vec<Output>,

    /// The messages of further announcements.
    #[serde(default)]
    pub announcements: Vec<RpcBFieldElements>,

    /// The fee, or none for the default one.
    #[serde(default)]
    pub fee: Option<RpcNativeCurrencyAmount>,

    /// What the transaction is for, shown to the user as the dapp's claim.
    #[serde(default)]
    pub note: Option<String>,
}

/// A UTXO that is not the wallet's, and what spending it takes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ForeignInput {
    pub utxo: RpcUtxo,
    pub aocl_leaf_index: u64,
    pub sender_randomness: Digest,
    pub receiver_preimage: Digest,

    /// The encoding of the `LockScriptAndWitness` that unlocks the UTXO.
    pub lock_script_and_witness: RpcBFieldElements,
}

/// An output of a dapp's transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    tag = "to",
    deny_unknown_fields
)]
pub enum Output {
    /// These coins go to the address, whose owner is notified on chain.
    Address {
        address: String,
        coins: Vec<RpcCoin>,
    },

    /// These coins go back to the wallet.
    Change { coins: Vec<RpcCoin> },

    /// The transaction creates this UTXO, of which the wallet notifies no one.
    Utxo {
        utxo: RpcUtxo,
        sender_randomness: Digest,
        receiver_digest: Digest,
    },
}

/// The result of `dapp_transact`: a transaction whose inputs are reserved, and
/// which lacks the witnesses of the dapp's type scripts. The dapp
/// computes them from the fields below and sends them with `dapp_prove`, or
/// gives the transaction up with `dapp_cancel`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Drafted {
    pub id: Digest,

    /// The encoding of the `TransactionKernel`.
    pub kernel: RpcBFieldElements,

    /// The encodings of the `SaltedUtxos` of the inputs and of the outputs.
    pub salted_inputs: RpcBFieldElements,
    pub salted_outputs: RpcBFieldElements,
}

/// The parameters of `dapp_prove`. The transaction then waits for the user's
/// approval, unless the user always allows the dapp.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProveRequest {
    pub id: Digest,

    /// The encoding of the `TypeScriptAndWitness` of every type script among
    /// the transaction's coins that `neptune-core` does not know.
    pub witnesses: Vec<RpcBFieldElements>,
}

/// The parameters of `dapp_key`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DappKeyRequest {
    pub index: u32,
}

/// The result of `dapp_key`: a key of the dapp's own, from which it derives what it
/// needs. It is the same after the phrase is restored, and it authorizes no spending
/// of the account's UTXOs.
///
/// Like every message of a session, it is authenticated but not encrypted, so
/// `neptune-defi`, which passes it on, can read it.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DappKey {
    pub key: Digest,
}

impl fmt::Debug for DappKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DappKey(..)")
    }
}

/// The parameters of `dapp_hashLock` and of `dapp_hashLockSecret`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HashLockRequest {
    /// The code of the hash function, 0 for SHA3-256.
    pub hash: u32,

    /// Which of the dapp's secrets, below 2^31.
    pub index: u32,
}

/// The result of `dapp_hashLock`: the image of a hash-lock secret of the dapp's, to
/// make a lock with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HashLockImage {
    /// 32 bytes, in hex.
    #[serde(with = "bytes_hex")]
    pub image: [u8; 32],
}

/// The result of `dapp_hashLockSecret`: the secret itself, which opens whatever the
/// dapp locked under its image. A dapp asks for it only to open the lock.
///
/// Like every message of a session, it is authenticated but not encrypted, so
/// `neptune-defi`, which passes it on, can read it, and whoever reads it can open
/// the lock. All these programs run on one machine, and `neptune-defi` lets no
/// other machine connect.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HashLockSecret {
    /// 32 bytes, in hex.
    #[serde(with = "bytes_hex")]
    pub secret: [u8; 32],
}

impl fmt::Debug for HashLockSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HashLockSecret(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A wallet is ready if and only if it has caught up, the node answers and
    /// has a peer, no peer is ahead, and the node's tip is younger than two
    /// hours; otherwise the first condition that fails is named.
    #[test]
    fn a_wallet_is_ready_only_if_caught_up_connected_and_recent() {
        use Readiness::*;
        let now = Timestamp::now();
        let peer = |height| Peer {
            address: "/ip4/1.2.3.4/tcp/9798".to_owned(),
            height,
            inbound: false,
            version: "0.21.0".to_owned(),
        };
        let peers = [peer(5)];
        let recent = Some(now - Timestamp::minutes(4));
        let at = Some(5);
        assert_eq!(Ready, readiness(true, at, Some(&peers), recent, now));

        assert_eq!(CatchingUp, readiness(false, at, Some(&peers), recent, now));
        assert_eq!(NodeSilent, readiness(true, None, Some(&peers), recent, now));
        assert_eq!(NodeSilent, readiness(true, at, Some(&peers), None, now));
        assert_eq!(NoPeers, readiness(true, at, Some(&[]), recent, now));
        assert_eq!(PeersUnknown, readiness(true, at, None, recent, now));
        let ahead = [peer(5), peer(6)];
        assert_eq!(PeerAhead, readiness(true, at, Some(&ahead), recent, now));
        let behind = [peer(4)];
        assert_eq!(Ready, readiness(true, at, Some(&behind), recent, now));
        let edge = Some(now - READY_TIP_AGE);
        assert_eq!(OldTip, readiness(true, at, Some(&peers), edge, now));
        let inside = Some(now - READY_TIP_AGE + Timestamp::millis(1));
        assert_eq!(Ready, readiness(true, at, Some(&peers), inside, now));

        let shown = serde_json::to_value(PeerAhead).unwrap();
        assert_eq!("no: a peer has a higher tip", shown);
    }
}
