//! Deposits into vaults, withdrawals from them, and sends of the tokens they
//! back, as a contract of the defi wallet.
//!
//! The service keeps the open vaults in step with the chain, and asks the wallet
//! for transactions with the token the user gave it by connecting it. The user
//! approves them in the wallet. It serves JSON-RPC, as the wallet does: the methods
//! `vault_*` for the user's client, and `contract_describe` for the wallet.

use std::collections::HashMap;
use std::collections::HashSet;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::header::AUTHORIZATION;
use axum::http::HeaderMap;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::response::Response;
use axum::routing::post;
use axum::Json;
use axum::Router;
use neptune_consensus::transaction::lock_script::LockScriptAndWitness;
use neptune_consensus::transaction::primitive_witness::SaltedUtxos;
use neptune_consensus::transaction::transaction_kernel::TransactionKernel;
use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;
use neptune_mutator_set::removal_record::absolute_index_set::AbsoluteIndexSet;
use neptune_primitives::block_height::BlockHeight;
use neptune_primitives::data_directory::DataDirectory;
use neptune_rpc_api::api::client::transport::Transport;
use neptune_rpc_api::api::rpc::RpcApi;
use neptune_rpc_api::model::common::RpcNativeCurrencyAmount;
use neptune_rpc_api::model::json::JsonError;
use neptune_rpc_api::model::wallet::transaction::RpcCoin;
use neptune_rpc_client::http::HttpClient;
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
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio::sync::Notify;

use super::open::OpenVaults;
use super::vault_lock_script;
use super::Vault;
use super::VaultAnnouncement;
use super::VaultState;
use crate::driver::Driver;
use crate::driver::DriverError;
use crate::driver::RpcChain;
use crate::plugin::cookie_hex;
use crate::wallet::api;
use crate::wallet::api::TransactionStatus;

/// The name under which the user connects the service to the wallet.
pub const CONTRACT: &str = "sofun";

/// The port on 127.0.0.1 where the service listens unless told otherwise, the
/// first one after the wallet's.
pub const DEFAULT_PORT: u16 = 9804;

/// The file that holds the cookie every request carries. The service writes a
/// new one at every start, and only the user can read it.
pub fn cookie_path(data_directory: &DataDirectory) -> PathBuf {
    data_directory
        .rpc_cookie_file_path()
        .with_file_name(".cookie-sofun")
}

/// How long the service waits before it follows the chain again after it could
/// not, unless a notification comes first.
const RETRY_DELAY: Duration = Duration::from_secs(10);

/// What a [`VaultService`] is given.
#[derive(Debug)]
pub struct Settings {
    /// Where the wallet serves its JSON-RPC interface.
    pub wallet_url: String,

    /// The wallet's directory, which holds the service's tokens.
    pub wallet_directory: PathBuf,

    /// Where the service listens, and the token that opens it, which it also
    /// gives to the wallet.
    pub server: api::ContractServer,

    /// The height from which the service looks for vaults.
    pub birthday: BlockHeight,

    /// How many blocks deep a reorganization may go for the service to follow
    /// it.
    pub depth: usize,
}

/// The parameters of `vault_deposit` and of `vault_withdraw`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AmountRequest {
    pub amount: RpcNativeCurrencyAmount,

    /// The account of the wallet.
    #[serde(default)]
    pub account: u32,
}

/// The parameters of `vault_send`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SendRequest {
    pub address: String,
    pub amount: RpcNativeCurrencyAmount,
    #[serde(default)]
    pub account: u32,
}

/// The result of `vault_deposit`, `vault_withdraw` and `vault_send`: the
/// transaction that the service asked the wallet for, which waits for the user's
/// approval unless the user always allows the service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Asked {
    pub id: Digest,
}

/// The result of `vault_balance`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Balance {
    /// The tokens that the account can spend now.
    pub available: RpcNativeCurrencyAmount,

    /// The most that one withdrawal can take now, which is what the fullest
    /// vault holds.
    pub largest_vault: RpcNativeCurrencyAmount,
}

/// Vaulted NPT, as a contract of the wallet.
#[derive(Debug)]
pub struct VaultService<C> {
    settings: Settings,
    chain: RpcChain<C>,
    vault: Vault,
    inner: Mutex<Inner>,

    /// Notified when there may be new blocks.
    blocks: Notify,
}

#[derive(Debug)]
struct Inner {
    driver: Driver<OpenVaults>,
    is_synced: bool,

    /// The vaults that the service's own transactions spend, by the
    /// transactions' ids, each with its account.
    // ponytail: a restart forgets these, and then a withdrawal may choose a vault
    // that an unconfirmed one spends, of which only one is confirmed. Read them
    // back from the wallet if that happens in practice.
    spending: HashMap<Digest, (u32, AbsoluteIndexSet)>,
}

/// Why a request failed, for the user.
type Failure = String;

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
            blocks: Notify::new(),
        })
    }

    fn driver(vault: Vault, depth: usize) -> Driver<OpenVaults> {
        Driver::new(OpenVaults::new(vault, depth as u64), depth)
    }

    /// Tell the service that there may be new blocks.
    pub fn notify(&self) {
        self.blocks.notify_one();
    }

    /// Keep the open vaults in step with the chain, forever.
    pub async fn follow(&self) {
        loop {
            let result = self.catch_up().await;
            if let Err(error) = &result {
                eprintln!("neptune-sofun: cannot follow the vaults: {error}");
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
            let birthday = self.settings.birthday;
            let result = inner.driver.catch_up_batch(birthday, &self.chain).await;
            inner.is_synced = matches!(result, Ok(false));
            match result {
                Ok(true) => {}
                Ok(false) => return Ok(()),
                Err(error @ DriverError::TooDeep { .. }) => {
                    eprintln!("neptune-sofun: {error}; looking for the vaults again");
                    inner.driver = Self::driver(self.vault, self.settings.depth);
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Register with the wallet under every account the service is connected
    /// to, so that the wallet can show its coins before the first request.
    pub async fn register_everywhere(&self) {
        let directory = self.settings.wallet_directory.join("contracts");
        let Ok(files) = std::fs::read_dir(directory) else {
            return;
        };
        for file in files.flatten() {
            let name = file.file_name();
            let account = name
                .to_str()
                .and_then(|name| name.strip_suffix(CONTRACT)?.strip_suffix('-')?.parse().ok());
            if let Some(account) = account {
                if let Err(error) = self.wallet(account).await {
                    eprintln!("neptune-sofun: account {account}: {error}");
                }
            }
        }
    }

    /// The wallet's interface for the account `account`, with which the service
    /// has registered.
    async fn wallet(&self, account: u32) -> Result<WalletClient, Failure> {
        let path = api::token_path(&self.settings.wallet_directory, CONTRACT, account);
        let token = std::fs::read(path).map_err(|_| {
            format!(
                "not connected to account {account} of the wallet; run \
                 `neptune-defi-wallet-cli connect {CONTRACT} --account {account}`"
            )
        })?;
        let url = self.settings.wallet_url.clone();
        let wallet = WalletClient(HttpClient::with_bearer_token(url, &cookie_hex(&token)));
        let registration = api::RegisterRequest {
            contract: CONTRACT.to_owned(),
            type_scripts: vec![self.vault.hash()],
            server: Some(self.settings.server.clone()),
        };
        let _: api::Registered = wallet.call("contract_register", registration).await?;
        Ok(wallet)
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

    fn token(&self, amount: NativeCurrencyAmount) -> RpcCoin {
        self.vault.token(amount).into()
    }

    /// Have `request` also create a vault holding `holding`.
    fn create_vault(&self, holding: NativeCurrencyAmount, request: &mut api::TransactRequest) {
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
        wallet: &WalletClient,
        amount: NativeCurrencyAmount,
        request: &mut api::TransactRequest,
    ) -> Result<(), Failure> {
        let utxos: Vec<api::ContractUtxo> = wallet.call("contract_utxos", json!([])).await?;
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
        let rest = total
            .checked_sub(&amount)
            .ok_or_else(|| format!("the account can spend only {} vNPT now", api::exact(total)))?;
        if !rest.is_zero() {
            request.outputs.push(api::Output::Change {
                coins: vec![self.token(rest)],
            });
        }
        Ok(())
    }

    async fn deposit(&self, request: AmountRequest) -> Result<Asked, Failure> {
        let amount = positive(request.amount)?;
        let wallet = self.wallet(request.account).await?;
        let mut transaction = with_note(format!("deposit {} NPT into a vault", api::exact(amount)));
        self.create_vault(amount, &mut transaction);
        transaction.outputs.push(api::Output::Change {
            coins: vec![self.token(amount)],
        });
        let id = self.ask_for(&wallet, transaction).await?;
        Ok(Asked { id })
    }

    async fn send(&self, request: SendRequest) -> Result<Asked, Failure> {
        let amount = positive(request.amount)?;
        let wallet = self.wallet(request.account).await?;
        let mut transaction = with_note(format!("send {} vNPT", api::exact(amount)));
        self.spend_tokens(&wallet, amount, &mut transaction).await?;
        transaction.outputs.push(api::Output::Address {
            address: request.address,
            coins: vec![self.token(amount)],
        });
        let id = self.ask_for(&wallet, transaction).await?;
        Ok(Asked { id })
    }

    async fn withdraw(&self, request: AmountRequest) -> Result<Asked, Failure> {
        let amount = positive(request.amount)?;
        let wallet = self.wallet(request.account).await?;
        let mut transaction =
            with_note(format!("withdraw {} NPT from a vault", api::exact(amount)));
        self.spend_tokens(&wallet, amount, &mut transaction).await?;

        // The lock is held until the vault is recorded as spent, so that no other
        // withdrawal chooses it.
        let mut inner = self.inner.lock().await;
        if !inner.is_synced {
            return Err("still looking for the vaults on the chain".to_owned());
        }
        self.forget_decided(&mut inner).await;
        let excluded = inner.spending.values().map(|(_, vault)| *vault).collect();
        let vaults = inner.driver.state();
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
        let spent = (request.account, vault.absolute_index_set());
        inner.spending.insert(id, spent);
        Ok(Asked { id })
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
            let status = wallet.request("contract_transaction", params).await;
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
                Err(error) => matches!(error, JsonError::Custom { .. }),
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
    async fn ask_for(
        &self,
        wallet: &WalletClient,
        request: api::TransactRequest,
    ) -> Result<Digest, Failure> {
        let drafted: api::Drafted = wallet.call("contract_transact", request).await?;
        let id = drafted.id;
        let given = match self.witness(&drafted) {
            Ok(witness) => {
                let request = api::ProveRequest {
                    id,
                    witnesses: vec![witness.encode().into()],
                };
                wallet.call::<Value>("contract_prove", request).await
            }
            Err(error) => Err(error),
        };
        if let Err(error) = given {
            // The wallet drops the transaction by itself later if this fails.
            let _ = wallet
                .call::<Value>("contract_cancel", api::IdRequest { id })
                .await;
            return Err(error);
        }
        Ok(id)
    }

    fn witness(
        &self,
        drafted: &api::Drafted,
    ) -> Result<neptune_consensus::type_scripts::TypeScriptAndWitness, Failure> {
        let malformed = |error| format!("the wallet's draft is malformed: {error}");
        let kernel = TransactionKernel::decode(&drafted.kernel.0)
            .map_err(|error| malformed(error.to_string()))?;
        let inputs = SaltedUtxos::decode(&drafted.salted_inputs.0)
            .map_err(|error| malformed(error.to_string()))?;
        let outputs = SaltedUtxos::decode(&drafted.salted_outputs.0)
            .map_err(|error| malformed(error.to_string()))?;
        Ok(self
            .vault
            .type_script_and_witness(&kernel, &inputs, &outputs))
    }

    async fn balance(&self, request: api::AccountRequest) -> Result<Balance, Failure> {
        let wallet = self.wallet(request.account).await?;
        let utxos: Vec<api::ContractUtxo> = wallet.call("contract_utxos", json!([])).await?;
        let available: NativeCurrencyAmount =
            utxos.iter().map(|utxo| self.tokens(&utxo.coins)).sum();
        let inner = self.inner.lock().await;
        Ok(Balance {
            available: available.into(),
            largest_vault: largest(inner.driver.state(), &HashSet::new()).into(),
        })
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

    async fn call(&self, method: &str, params: Value) -> Result<Value, (i32, Failure)> {
        let failed = |error| (-32000, error);
        Ok(match method {
            "vault_balance" => json!(self.balance(parse(params)?).await.map_err(failed)?),
            "vault_deposit" => json!(self.deposit(parse(params)?).await.map_err(failed)?),
            "vault_withdraw" => json!(self.withdraw(parse(params)?).await.map_err(failed)?),
            "vault_send" => json!(self.send(parse(params)?).await.map_err(failed)?),
            "contract_describe" => {
                #[derive(Deserialize)]
                struct Described {
                    coins: Vec<api::OtherCoins>,
                }
                let Described { coins } = parse(params)?;
                json!(self.describe(&coins))
            }
            _ => return Err((-32601, format!("there is no method {method}"))),
        })
    }

    /// Serve the JSON-RPC interface on `listener` to whoever has the token in the
    /// settings.
    pub async fn serve(self: Arc<Self>, listener: TcpListener) -> io::Result<()> {
        let app = Router::new().route("/", post(handle)).with_state(self);
        axum::serve(listener, app).await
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

fn positive(amount: RpcNativeCurrencyAmount) -> Result<NativeCurrencyAmount, Failure> {
    if amount.0 > NativeCurrencyAmount::zero() {
        Ok(amount.0)
    } else {
        Err("the amount must be more than 0".to_owned())
    }
}

fn with_note(note: String) -> api::TransactRequest {
    api::TransactRequest {
        inputs: vec![],
        foreign_inputs: vec![],
        outputs: vec![],
        announcements: vec![],
        fee: None,
        note: Some(note),
    }
}

fn parse<P: DeserializeOwned>(params: Value) -> Result<P, (i32, Failure)> {
    serde_json::from_value(params).map_err(|error| (-32602, error.to_string()))
}

/// The wallet's interface for one connection.
struct WalletClient(HttpClient);

impl WalletClient {
    async fn request<R: DeserializeOwned>(
        &self,
        method: &str,
        params: impl Serialize,
    ) -> Result<R, JsonError> {
        let result = self.0.call(method, json!(params)).await?;
        serde_json::from_value(result).map_err(|error| JsonError::ConnectionFailed {
            message: format!("the wallet's answer is malformed: {error}"),
        })
    }

    async fn call<R: DeserializeOwned>(
        &self,
        method: &str,
        params: impl Serialize,
    ) -> Result<R, Failure> {
        let result = self.request(method, params).await;
        result.map_err(|error| match error {
            JsonError::Custom { message, .. } => format!("the wallet refuses: {message}"),
            JsonError::ConnectionFailed { message } => {
                format!("cannot reach the wallet; is it running? {message}")
            }
            error => error.to_string(),
        })
    }
}

#[derive(Deserialize)]
struct Request {
    method: String,
    #[serde(default)]
    params: Value,
    #[serde(default)]
    id: Value,
}

/// Answer one request, if it carries the token.
async fn handle<C: RpcApi + Clone + Send + Sync + 'static>(
    State(service): State<Arc<VaultService<C>>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let token = format!("Bearer {}", service.settings.server.token);
    let is_authorized = headers
        .get(AUTHORIZATION)
        .is_some_and(|value| value.as_bytes() == token.as_bytes());
    if !is_authorized {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let (id, result) = match serde_json::from_slice::<Request>(&body) {
        Ok(Request { method, params, id }) => (id, service.call(&method, params).await),
        Err(error) => (Value::Null, Err((-32700, error.to_string()))),
    };
    let response = match result {
        Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
        Err((code, message)) => {
            json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
        }
    };
    Json(response).into_response()
}
