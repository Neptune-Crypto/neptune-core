//! Deposits into vaults, withdrawals from them, and sends of the tokens they
//! back, as a dapp of the defi wallet.
//!
//! The service keeps the open vaults, and the bids of SOFuN, in step with the
//! chain. It asks `neptune-defi-wallet` for transactions, through `neptune-defi`,
//! in a session under the token the user gave it by connecting it. The user
//! approves them there. It answers `neptune-defi-wallet`, which opens sessions
//! too: the methods `vault_*` and [`bid_*`](sofun::service), which the user's
//! client calls with `defi_askDapp`, and `dapp_describe`, `dapp_constrained` and
//! `dapp_connected`.

use std::collections::HashMap;
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use neptune_consensus::transaction::lock_script::LockScriptAndWitness;
use neptune_consensus::transaction::primitive_witness::SaltedUtxos;
use neptune_consensus::transaction::transaction_kernel::TransactionKernel;
use neptune_consensus::transaction::utxo::Utxo;
use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;
use neptune_consensus::type_scripts::TypeScriptAndWitness;
use neptune_mutator_set::removal_record::absolute_index_set::AbsoluteIndexSet;
use neptune_primitives::block_height::BlockHeight;
use neptune_rpc_api::api::rpc::RpcApi;
use neptune_rpc_api::model::common::RpcNativeCurrencyAmount;
use neptune_rpc_api::model::wallet::transaction::RpcCoin;
use num_traits::CheckedAdd;
use num_traits::CheckedSub;
use num_traits::Zero;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde::Serialize;
use serde_json::json;
use serde_json::Value;
use tasm_lib::prelude::Digest;
use tasm_lib::triton_vm::prelude::BFieldCodec;
use tokio::sync::Mutex;
use tokio::sync::Notify;

use super::open::OpenVaults;
use super::vault_lock_script;
use super::Vault;
use super::VaultAnnouncement;
use super::VaultState;
use crate::cookie::Cookie;
use crate::driver::Driver;
use crate::driver::DriverError;
use crate::driver::RpcChain;
use crate::plugin::Requester;
use crate::standing_swap_order::sofun;
use crate::standing_swap_order::sofun::own::BidKeys;
use crate::standing_swap_order::sofun::own::Bids;
use crate::wallet::api;
use crate::wallet::api::TransactionStatus;
use crate::wallet::daemon;
use crate::wallet::daemon::parse;
use crate::wallet::daemon::NoParams;
use crate::wallet::methods::Field;
use crate::wallet::methods::FieldType;
use crate::wallet::methods::Method;
use crate::wallet::methods::MethodResult;
use crate::wallet::methods::Shown;
use crate::wallet::session::Answerer;
use crate::wallet::session::Asker;
use crate::wallet::session::CallError;
use crate::wallet::session::DappSession;
use crate::wallet::session::Sessions;
use crate::wallet::session::WALLET;

/// The name under which the user connects the service to the wallet.
pub const DAPP: &str = "sofun";

/// What the service is for, which clients show on its screen.
pub const HELP: &str = "Vaulted NPT, and bids that offer it for time-locked NPT";

/// How long the service waits before it follows the chain again after it could
/// not, unless a notification comes first.
const RETRY_DELAY: Duration = Duration::from_secs(10);

/// What a [`VaultService`] is given.
#[derive(Debug)]
pub struct Settings {
    /// The connection to `neptune-defi`, through which the service reaches
    /// `neptune-defi-wallet`.
    pub requester: Requester,

    /// The wallet's directory, which holds the service's tokens.
    pub wallet_directory: PathBuf,

    /// The height of the first block that the service reads. It finds no vault
    /// and no bid created in an earlier one.
    pub scan_from: BlockHeight,

    /// How many blocks deep a reorganization may go for the service to follow
    /// it.
    pub depth: usize,
}

/// The parameters of `vault_deposit` and of `vault_withdraw`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AmountRequest {
    pub amount: RpcNativeCurrencyAmount,
}

/// The parameters of `vault_send`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SendRequest {
    pub address: String,
    pub amount: RpcNativeCurrencyAmount,
}

/// The one row of the result of `vault_balance`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Balance {
    /// The tokens that the account can spend now.
    #[serde(rename = "available")]
    pub available_vnpt: RpcNativeCurrencyAmount,

    /// The most NPT that one withdrawal can take now, which is what the fullest
    /// vault holds.
    #[serde(rename = "largestWithdrawal")]
    pub largest_withdrawal_npt: RpcNativeCurrencyAmount,
}

/// The methods of the service that the user calls.
pub(crate) fn methods() -> Vec<Method> {
    let amount = Field::new("amount", FieldType::Amount);
    let asks = |name: &str, help: &str, params| Method {
        name: name.to_owned(),
        help: help.to_owned(),
        params,
        result: MethodResult::Transaction,
        only_reads: false,
        preview: None,
        shown: Shown::Action,
    };
    vec![
        Method {
            name: "vault_balance".to_owned(),
            help: "Show the vNPT that the account can spend now".to_owned(),
            params: vec![],
            result: MethodResult::Record(vec![
                Field::new("available", FieldType::Amount).of("vNPT"),
                Field::new("largestWithdrawal", FieldType::Amount).of("NPT"),
            ]),
            only_reads: true,
            preview: None,
            shown: Shown::Action,
        },
        asks(
            "vault_deposit",
            "Deposit NPT into a vault, for as much vNPT",
            vec![amount.clone().of("NPT")],
        ),
        asks(
            "vault_withdraw",
            "Withdraw NPT from a vault, for as much vNPT",
            vec![amount.clone().of("NPT")],
        ),
        asks(
            "vault_send",
            "Send vNPT to an address",
            vec![Field::new("address", FieldType::Address), amount.of("vNPT")],
        ),
    ]
}

/// Vaulted NPT and the bids that offer it, as a dapp of the wallet.
#[derive(Debug)]
pub struct VaultService<C> {
    pub(crate) settings: Settings,
    pub(crate) chain: RpcChain<C>,
    vault: Vault,
    pub(crate) inner: Mutex<Inner>,

    /// The keys of the bids of each account, from index 0 on, as far as they were
    /// needed.
    pub(crate) bid_keys: Mutex<HashMap<u32, Vec<BidKeys>>>,

    /// Notified when there may be new blocks.
    blocks: Notify,

    /// The sessions of `neptune-defi-wallet`'s.
    sessions: std::sync::Mutex<Sessions>,

    /// The token under which the service last registered, by account.
    /// `neptune-defi-wallet` keeps a registration until the dapp is
    /// disconnected, which ends the token.
    registered: std::sync::Mutex<HashMap<u32, Cookie>>,
}

#[derive(Debug)]
pub(crate) struct Inner {
    /// The open vaults, and the bids.
    pub(crate) driver: Driver<(OpenVaults, Bids)>,
    is_synced: bool,

    /// The vaults that the service's own transactions spend, by the
    /// transactions' ids, each with its account.
    // ponytail: a restart forgets these, and then a withdrawal may choose a vault
    // that an unconfirmed one spends, of which only one is confirmed. Read them
    // back from the wallet if that happens in practice.
    spending: HashMap<Digest, (u32, AbsoluteIndexSet)>,
}

impl Inner {
    /// Fail unless the vaults and the bids reflect the tip.
    pub(crate) fn check_synced(&self) -> Result<(), Failure> {
        if self.is_synced {
            Ok(())
        } else {
            Err("neptune-sofun is still reading the chain".to_owned())
        }
    }
}

/// Why a request failed, for the user.
pub(crate) type Failure = String;

impl<C: RpcApi + Clone + Send + Sync + 'static> VaultService<C> {
    pub fn new(settings: Settings, client: C) -> Arc<Self> {
        let vault = Vault::vnpt();
        let driver = Self::driver(vault, settings.depth);
        Arc::new(Self {
            settings,
            chain: RpcChain { client },
            vault,
            inner: Mutex::new(Inner {
                driver,
                is_synced: false,
                spending: HashMap::new(),
            }),
            bid_keys: Mutex::default(),
            blocks: Notify::new(),
            sessions: std::sync::Mutex::default(),
            registered: std::sync::Mutex::default(),
        })
    }

    fn driver(vault: Vault, depth: usize) -> Driver<(OpenVaults, Bids)> {
        let vaults = OpenVaults::new(vault, depth as u64);
        Driver::new((vaults, Bids::default()), depth)
    }

    /// Tell the service that there may be new blocks.
    pub fn notify(&self) {
        self.blocks.notify_one();
    }

    /// Keep the open vaults and the bids in step with the chain, forever.
    pub async fn follow(&self) {
        loop {
            let result = self.catch_up().await;
            if let Err(error) = &result {
                eprintln!("neptune-sofun: cannot follow the chain: {error}");
            }
            tokio::select! {
                () = self.blocks.notified() => {}
                () = tokio::time::sleep(RETRY_DELAY), if result.is_err() => {}
            }
        }
    }

    /// Apply the blocks up to the tip. Requests are answered between batches.
    async fn catch_up(&self) -> Result<(), DriverError> {
        loop {
            let mut inner = self.inner.lock().await;
            let scan_from = self.settings.scan_from;
            let result = inner.driver.catch_up_batch(scan_from, &self.chain).await;
            inner.is_synced = matches!(result, Ok(false));
            match result {
                Ok(true) => {}
                Ok(false) => return Ok(()),
                Err(error @ DriverError::TooDeep { .. }) => {
                    eprintln!("neptune-sofun: {error}; reading the chain again");
                    inner.driver = Self::driver(self.vault, self.settings.depth);
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Register with `neptune-defi-wallet` under every account the service is
    /// connected to, so that it can show the service's coins and methods before
    /// the first request. Try again until that succeeded, since
    /// `neptune-defi-wallet` may start later.
    pub async fn register_everywhere(&self) {
        let mut reported = String::new();
        while let Err(error) = self.try_register_everywhere().await {
            if error != reported {
                eprintln!("neptune-sofun: {error}");
                reported = error;
            }
            tokio::time::sleep(RETRY_DELAY).await;
        }
    }

    /// Register under every account, and return the last failure, if any.
    async fn try_register_everywhere(&self) -> Result<(), Failure> {
        let mut result = Ok(());
        let directory = self.settings.wallet_directory.join("dapps");
        let Ok(files) = std::fs::read_dir(directory) else {
            return result;
        };
        for file in files.flatten() {
            let name = file.file_name();
            let account = name
                .to_str()
                .and_then(|name| name.strip_suffix(DAPP)?.strip_suffix('-')?.parse().ok());
            if let Some(account) = account {
                if let Err(error) = self.wallet(account).await {
                    result = Err(format!("account {account}: {error}"));
                }
            }
        }
        result
    }

    fn read_token(&self, account: u32) -> Result<Cookie, Failure> {
        let path = api::token_path(&self.settings.wallet_directory, DAPP, account);
        let token = std::fs::read(path).ok();
        token
            .and_then(|token| token.try_into().ok())
            .ok_or_else(|| format!("there is no token for account {account}"))
    }

    /// The wallet's interface for the account `account`, with which the service
    /// has registered under the account's current token.
    pub(crate) async fn wallet(&self, account: u32) -> Result<DappSession, Failure> {
        let token = self.read_token(account)?;
        let requester = self.settings.requester.clone();
        let wallet = DappSession::open(requester, WALLET, token, DAPP, account)
            .await
            .map_err(|error| error.to_string())?;
        if self.registered.lock().unwrap().get(&account) == Some(&token) {
            return Ok(wallet);
        }
        let registration = api::RegisterRequest {
            dapp: DAPP.to_owned(),
            type_scripts: vec![self.vault.hash()],
            // The bids come first, so that their actions are offered before
            // the vault's.
            methods: [sofun::service::methods(), methods()].concat(),
            help: Some(HELP.to_owned()),
        };
        let registered: api::Registered = call(&wallet, "dapp_register", registration).await?;
        if registered.api_version != api::DAPP_API_VERSION {
            return Err(format!(
                "neptune-defi-wallet speaks version {} of the interface for dapps, and \
                 neptune-sofun version {}",
                registered.api_version,
                api::DAPP_API_VERSION
            ));
        }
        self.registered.lock().unwrap().insert(account, token);
        Ok(wallet)
    }

    /// The address at which the account `account` receives a payment, which
    /// changes once a payment to it is confirmed.
    pub async fn receiving_address(&self, account: u32) -> Result<String, Failure> {
        let wallet = self.wallet(account).await?;
        let received: api::Receive = call(&wallet, "dapp_receivingAddress", json!([])).await?;
        Ok(received.address)
    }

    /// The tokens that `coins` hold.
    fn tokens(&self, coins: &[RpcCoin]) -> NativeCurrencyAmount {
        coins
            .iter()
            .filter(|coin| coin.type_script_hash == self.vault.hash())
            .filter_map(|coin| VaultState::decode(&coin.state.0).ok())
            .filter_map(|state| match *state {
                VaultState::Token(amount) => Some(amount),
                VaultState::Marker => None,
            })
            .sum()
    }

    pub(crate) fn token(&self, amount: NativeCurrencyAmount) -> RpcCoin {
        self.vault.token(amount).into()
    }

    /// Have `request` also create a vault holding `holding`.
    pub(crate) fn create_vault(
        &self,
        holding: NativeCurrencyAmount,
        request: &mut api::TransactRequest,
    ) {
        let created = VaultAnnouncement {
            sender_randomness: rand::random(),
            receiver_preimage: rand::random(),
            utxo: self.vault.vault_utxo(holding),
        };
        request
            .announcements
            .push(created.announcement().message.into());
        request.outputs.push(api::Output::Utxo {
            utxo: created.utxo.into(),
            sender_randomness: created.sender_randomness,
            receiver_digest: created.receiver_preimage.hash(),
        });
    }

    /// Have `request` spend UTXOs with at least `amount` tokens, the largest
    /// first, and return the rest to the account.
    async fn spend_tokens(
        &self,
        wallet: &DappSession,
        amount: NativeCurrencyAmount,
        request: &mut api::TransactRequest,
    ) -> Result<(), Failure> {
        let lacking = self.spend_up_to(wallet, amount, request).await?;
        if lacking.is_zero() {
            return Ok(());
        }
        let total = amount.checked_sub(&lacking).unwrap_or_default();
        Err(format!(
            "the account can spend only {} vNPT now",
            api::exact(total)
        ))
    }

    /// Have `request` spend UTXOs with at least `amount` tokens, as
    /// [`Self::spend_tokens`] does, or all that the account can spend if they hold
    /// less. Return how many tokens are lacking.
    pub(crate) async fn spend_up_to(
        &self,
        wallet: &DappSession,
        amount: NativeCurrencyAmount,
        request: &mut api::TransactRequest,
    ) -> Result<NativeCurrencyAmount, Failure> {
        let utxos: Vec<api::DappUtxo> = call(wallet, "dapp_utxos", json!([])).await?;
        let mut utxos: Vec<_> = utxos
            .into_iter()
            .map(|utxo| (self.tokens(&utxo.coins), utxo.id))
            .collect();
        utxos.sort_by_key(|(tokens, _)| std::cmp::Reverse(*tokens));
        let mut total = NativeCurrencyAmount::zero();
        for (tokens, id) in utxos {
            if total >= amount {
                break;
            }
            total = total.checked_add(&tokens).ok_or("too many tokens")?;
            request.inputs.push(id);
        }
        let Some(rest) = total.checked_sub(&amount) else {
            return Ok(amount.checked_sub(&total).unwrap_or_default());
        };
        if !rest.is_zero() {
            request.outputs.push(api::Output::Change {
                coins: vec![self.token(rest)],
            });
        }
        Ok(NativeCurrencyAmount::zero())
    }

    async fn deposit(&self, account: u32, request: AmountRequest) -> Result<api::Asked, Failure> {
        let amount = positive(request.amount)?;
        let wallet = self.wallet(account).await?;
        let mut transaction = with_note(format!("deposit {} NPT into a vault", api::exact(amount)));
        self.create_vault(amount, &mut transaction);
        transaction.outputs.push(api::Output::Change {
            coins: vec![self.token(amount)],
        });
        let id = self.ask_for(&wallet, transaction).await?;
        Ok(api::Asked { id })
    }

    async fn send(&self, account: u32, request: SendRequest) -> Result<api::Asked, Failure> {
        let amount = positive(request.amount)?;
        let wallet = self.wallet(account).await?;
        let mut transaction = with_note(format!("send {} vNPT", api::exact(amount)));
        self.spend_tokens(&wallet, amount, &mut transaction).await?;
        transaction.outputs.push(api::Output::Address {
            address: request.address,
            coins: vec![self.token(amount)],
        });
        let id = self.ask_for(&wallet, transaction).await?;
        Ok(api::Asked { id })
    }

    async fn withdraw(&self, account: u32, request: AmountRequest) -> Result<api::Asked, Failure> {
        let amount = positive(request.amount)?;
        let wallet = self.wallet(account).await?;
        let mut transaction =
            with_note(format!("withdraw {} NPT from a vault", api::exact(amount)));
        self.spend_tokens(&wallet, amount, &mut transaction).await?;

        // The lock is held until the vault is recorded as spent, so that no other
        // withdrawal chooses it.
        let mut inner = self.inner.lock().await;
        inner.check_synced()?;
        self.forget_decided(&mut inner).await;
        let excluded = inner.spending.values().map(|(_, vault)| *vault).collect();
        let (vaults, _) = inner.driver.state();
        let vault = vaults.choose(amount, &excluded).cloned().ok_or_else(|| {
            format!(
                "no vault holds that much; the most one withdrawal can take now is {} NPT",
                api::exact(largest(vaults, &excluded))
            )
        })?;
        let unlock = LockScriptAndWitness::new(vault_lock_script().program);
        transaction.foreign_inputs.push(api::ForeignInput {
            utxo: vault.announcement.utxo.clone().into(),
            aocl_leaf_index: vault.aocl_leaf_index,
            sender_randomness: vault.announcement.sender_randomness,
            receiver_preimage: vault.announcement.receiver_preimage,
            lock_script_and_witness: unlock.encode().into(),
        });
        let rest = vault
            .holding
            .checked_sub(&amount)
            .expect("the vault chosen holds enough");
        if !rest.is_zero() {
            self.create_vault(rest, &mut transaction);
        }
        let id = self.ask_for(&wallet, transaction).await?;
        let spent = (account, vault.absolute_index_set());
        inner.spending.insert(id, spent);
        Ok(api::Asked { id })
    }

    /// Forget the vaults that the service's transactions no longer spend: those
    /// of transactions that a block decided or that will not be sent. The chain
    /// shows the vaults of the confirmed ones as spent.
    async fn forget_decided(&self, inner: &mut Inner) {
        let mut decided = vec![];
        for (id, (account, _)) in &inner.spending {
            let Ok(wallet) = self.wallet(*account).await else {
                continue;
            };
            let params = api::IdRequest { id: *id };
            let status = wallet.call("dapp_transaction", params).await;
            let is_decided = match status {
                Ok(status) => !matches!(
                    status,
                    TransactionStatus::Drafted
                        | TransactionStatus::WaitingForApproval
                        | TransactionStatus::Queued
                        | TransactionStatus::Proving
                        | TransactionStatus::Submitted
                ),
                // The wallet dropped it, unless the wallet did not answer.
                Err(error) => matches!(error, CallError::Refused(_)),
            };
            if is_decided {
                decided.push(*id);
            }
        }
        for id in decided {
            inner.spending.remove(&id);
        }
    }

    /// Ask the wallet for `request`, and give it the vault type script's witness.
    pub(crate) async fn ask_for(
        &self,
        wallet: &DappSession,
        request: api::TransactRequest,
    ) -> Result<Digest, Failure> {
        let drafted = call(wallet, "dapp_transact", request).await?;
        self.complete(wallet, drafted).await
    }

    /// Give the wallet the vault type script's witness for `drafted`, if a coin of
    /// the transaction names that type script.
    pub(crate) async fn complete(
        &self,
        wallet: &DappSession,
        drafted: api::Drafted,
    ) -> Result<Digest, Failure> {
        let id = drafted.id;
        let given = match self.witness(&drafted) {
            Ok(witness) => {
                let witnesses = witness.iter().map(|witness| witness.encode().into());
                let request = api::ProveRequest {
                    id,
                    witnesses: witnesses.collect(),
                };
                call::<Value>(wallet, "dapp_prove", request).await
            }
            Err(error) => Err(error),
        };
        if let Err(error) = given {
            // The wallet drops the transaction by itself later if this fails.
            let _ = wallet
                .call::<Value>("dapp_cancel", api::IdRequest { id })
                .await;
            return Err(error);
        }
        Ok(id)
    }

    fn witness(&self, drafted: &api::Drafted) -> Result<Option<TypeScriptAndWitness>, Failure> {
        let malformed = |error| format!("the wallet's draft is malformed: {error}");
        let kernel = TransactionKernel::decode(&drafted.kernel.0)
            .map_err(|error| malformed(error.to_string()))?;
        let inputs = SaltedUtxos::decode(&drafted.salted_inputs.0)
            .map_err(|error| malformed(error.to_string()))?;
        let outputs = SaltedUtxos::decode(&drafted.salted_outputs.0)
            .map_err(|error| malformed(error.to_string()))?;
        let is_named = Utxo::type_script_hashes(inputs.utxos.iter().chain(&outputs.utxos))
            .contains(&self.vault.hash());
        Ok(is_named.then(|| {
            self.vault
                .type_script_and_witness(&kernel, &inputs, &outputs)
        }))
    }

    async fn balance(&self, account: u32) -> Result<Balance, Failure> {
        let wallet = self.wallet(account).await?;
        let utxos: Vec<api::DappUtxo> = call(&wallet, "dapp_utxos", json!([])).await?;
        let available: NativeCurrencyAmount =
            utxos.iter().map(|utxo| self.tokens(&utxo.coins)).sum();
        let inner = self.inner.lock().await;
        Ok(Balance {
            available_vnpt: available.into(),
            largest_withdrawal_npt: largest(&inner.driver.state().0, &HashSet::new()).into(),
        })
    }

    /// What the account holds under a condition, for the wallet: its vNPT,
    /// which the NPT in vaults backs, and what its bids offer or won.
    async fn constrained(&self, account: u32) -> Result<Vec<api::Constrained>, Failure> {
        let balance = self.balance(account).await?;
        let vnpt = NativeCurrencyAmount::from(balance.available_vnpt);
        let vaulted = (!vnpt.is_zero()).then(|| api::Constrained {
            amount: vnpt.into(),
            what: "vNPT, backed by NPT in vaults; withdraw it to spend it as NPT".to_owned(),
        });
        let bids = self.list_bids(account).await?.into_iter();
        let held = bids.filter_map(|bid| match bid.status.as_str() {
            "open" => Some(api::Constrained {
                amount: bid.offers_vnpt,
                what: format!(
                    "vNPT offered by bid {}; cancel the bid to get it back",
                    bid.bid
                ),
            }),
            "filled" => Some(api::Constrained {
                amount: bid.demands_npt,
                what: format!(
                    "NPT won by bid {}; claim it from {}",
                    bid.bid,
                    bid.release_date
                        .map_or_else(String::new, crate::wallet::methods::to_the_minute)
                ),
            }),
            _ => None,
        });
        Ok(vaulted.into_iter().chain(held).collect())
    }

    /// What each of `coins` is, for the wallet.
    fn describe(&self, coins: &[api::OtherCoins]) -> Vec<Option<String>> {
        coins
            .iter()
            .map(|coins| {
                if coins.type_script_hash != self.vault.hash() {
                    return None;
                }
                let states = coins.states.iter().cloned();
                let coins: Vec<_> = states
                    .map(|state| RpcCoin {
                        type_script_hash: self.vault.hash(),
                        state,
                    })
                    .collect();
                let is_marker = |coin: &RpcCoin| {
                    VaultState::decode(&coin.state.0)
                        .is_ok_and(|state| matches!(*state, VaultState::Marker))
                };
                if coins.iter().any(is_marker) {
                    return Some("a vault".to_owned());
                }
                Some(format!("{} vNPT", api::exact(self.tokens(&coins))))
            })
            .collect()
    }
}

impl<C: RpcApi + Clone + Send + Sync + 'static> Answerer for VaultService<C> {
    const ASKER: Asker = Asker::Wallet;

    fn sessions(&self) -> &std::sync::Mutex<Sessions> {
        &self.sessions
    }

    async fn token(&self, dapp: &str, account: u32) -> Result<Cookie, String> {
        if dapp != DAPP {
            return Err(format!("this is the dapp {DAPP}"));
        }
        self.read_token(account)
    }

    async fn call(
        &self,
        _token: &Cookie,
        account: u32,
        method: &str,
        params: Value,
    ) -> Result<Value, daemon::Failure> {
        let failed = |error| daemon::Failure::new(daemon::Failure::REFUSED, error);
        Ok(match method {
            "vault_balance" => {
                let NoParams {} = parse(params)?;
                json!(self.balance(account).await.map_err(failed)?)
            }
            "vault_deposit" => {
                json!(self
                    .deposit(account, parse(params)?)
                    .await
                    .map_err(failed)?)
            }
            "vault_withdraw" => {
                json!(self
                    .withdraw(account, parse(params)?)
                    .await
                    .map_err(failed)?)
            }
            "vault_send" => json!(self.send(account, parse(params)?).await.map_err(failed)?),
            // Reaching the wallet registers with it.
            "dapp_connected" => {
                let NoParams {} = parse(params)?;
                self.wallet(account).await.map_err(failed)?;
                json!({})
            }
            "dapp_constrained" => {
                let NoParams {} = parse(params)?;
                json!(self.constrained(account).await.map_err(failed)?)
            }
            "dapp_describe" => {
                let api::DescribeRequest { coins } = parse(params)?;
                json!(self.describe(&coins))
            }
            _ => self.call_bid(account, method, params).await?,
        })
    }
}

/// What the fullest vault of `vaults` holds, but for those `excluded`.
fn largest(vaults: &OpenVaults, excluded: &HashSet<AbsoluteIndexSet>) -> NativeCurrencyAmount {
    vaults
        .open()
        .filter(|vault| !excluded.contains(&vault.absolute_index_set()))
        .map(|vault| vault.holding)
        .max()
        .unwrap_or_else(NativeCurrencyAmount::zero)
}

pub(crate) fn positive(amount: RpcNativeCurrencyAmount) -> Result<NativeCurrencyAmount, Failure> {
    if amount.0 > NativeCurrencyAmount::zero() {
        Ok(amount.0)
    } else {
        Err("the amount must be more than 0".to_owned())
    }
}

pub(crate) fn with_note(note: String) -> api::TransactRequest {
    api::TransactRequest {
        inputs: vec![],
        foreign_inputs: vec![],
        outputs: vec![],
        announcements: vec![],
        fee: None,
        note: Some(note),
    }
}

/// The result of a method of `neptune-defi-wallet`'s, or why there is none, for the
/// user.
pub(crate) async fn call<R: DeserializeOwned>(
    wallet: &DappSession,
    method: &str,
    params: impl Serialize,
) -> Result<R, Failure> {
    let result = wallet.call(method, params).await;
    result.map_err(|error| error.to_string())
}
