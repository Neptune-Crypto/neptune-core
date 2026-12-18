//! The JSON-RPC interface of `neptune-defi-wallet`: where it is served, and the
//! parameters and results of its methods.
//!
//! The interface follows `neptune-core`'s: a method is called by a `POST` of a
//! JSON-RPC request to `/`, its parameters are an array or an object, and an
//! amount is a string that counts nau. Every request carries the wallet's
//! cookie, in hex, as its bearer token.

use std::path::PathBuf;

use neptune_primitives::data_directory::DataDirectory;
use neptune_primitives::network::Network;
use neptune_primitives::timestamp::Timestamp;
use neptune_rpc_api::model::common::RpcBFieldElements;
use neptune_rpc_api::model::common::RpcNativeCurrencyAmount;
use neptune_rpc_api::model::wallet::transaction::RpcCoin;
use serde::Deserialize;
use serde::Serialize;
use tasm_lib::prelude::Digest;

use crate::chain::BlockId;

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

/// The file that holds the cookie every request carries. The wallet writes a
/// new one at every start, and only the user can read it.
pub fn cookie_path(data_directory: &DataDirectory) -> PathBuf {
    wallet_directory(data_directory).join(".cookie")
}

/// The result of `defi_status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub network: Network,

    /// The block the wallet applied last, if it applied any.
    pub block: Option<BlockId>,

    /// The height of the node's tip, if the node answers.
    pub node_height: Option<u64>,

    /// Whether the wallet has caught up with the node. While it has not, the
    /// balance is not up to date and the wallet builds no transaction.
    pub is_synced: bool,
}

/// The result of `defi_balance`: what the unspent UTXOs hold. The NPT of each is
/// counted in exactly one field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Balance {
    /// What transactions can spend now.
    pub available: RpcNativeCurrencyAmount,

    /// What is locked until a release date.
    pub time_locked: RpcNativeCurrencyAmount,

    /// The inputs of transactions without an outcome. What they pay back to the
    /// wallet becomes available when they are confirmed.
    pub unconfirmed: RpcNativeCurrencyAmount,

    /// The NPT in UTXOs that carry other coins too, which the wallet does not
    /// spend.
    pub with_other_coins: RpcNativeCurrencyAmount,

    /// The coins of type scripts that `neptune-core` does not know, by type
    /// script.
    pub other_coins: Vec<OtherCoins>,
}

/// The coins of one type script.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OtherCoins {
    pub type_script_hash: Digest,

    /// The state of each coin. What it means, such as an amount, only the type
    /// script's contract can tell.
    pub states: Vec<RpcBFieldElements>,
}

/// The result of `defi_receive`.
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
}

/// The parameters of `defi_consolidate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConsolidateRequest {
    /// The fee, or none for the default one.
    #[serde(default)]
    pub fee: Option<RpcNativeCurrencyAmount>,
}

/// The result of `defi_send` and of `defi_consolidate`: a transaction that the
/// wallet built, and will prove and submit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Sent {
    pub id: Digest,
    pub fee: RpcNativeCurrencyAmount,

    /// When the transaction retires. No block with a later timestamp may
    /// contain it.
    pub retirement: Option<Timestamp>,
}

/// The parameters of `defi_cancel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CancelRequest {
    pub id: Digest,
}

/// The parameters of `defi_history`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HistoryRequest {
    /// Which [`PAGE_SIZE`] entries of either list to return; 0 for the newest.
    #[serde(default)]
    pub page: usize,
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
    pub other_coins: Vec<RpcCoin>,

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
    pub payments: Vec<Payment>,
    pub fee: RpcNativeCurrencyAmount,
    pub timestamp: Timestamp,
    pub retirement: Option<Timestamp>,
    pub status: TransactionStatus,
}

/// How far a transaction is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "state")]
pub enum TransactionStatus {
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
