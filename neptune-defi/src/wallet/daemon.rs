//! The wallet as a service: it follows the chain, serves the JSON-RPC interface
//! of [`super::api`], and proves and submits the transactions it is asked for,
//! one at a time.

use std::collections::HashMap;
use std::collections::HashSet;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::DefaultBodyLimit;
use axum::extract::State;
use axum::http::header::AUTHORIZATION;
use axum::http::HeaderMap;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::response::Response;
use axum::routing::post;
use axum::Json;
use axum::Router;
use neptune_consensus::transaction::primitive_witness::PrimitiveWitness;
use neptune_consensus::transaction::utxo::Coin;
use neptune_consensus::type_scripts::known_type_scripts::is_known_type_script;
use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;
use neptune_consensus::type_scripts::TypeScriptAndWitness;
use neptune_primitives::block_height::BlockHeight;
use neptune_primitives::network::Network;
use neptune_primitives::timestamp::Timestamp;
use neptune_rpc_api::api::client::transport::Transport;
use neptune_rpc_api::api::rpc::RpcApi;
use neptune_rpc_client::http::HttpClient;
use neptune_wallet::address::KeyType;
use num_traits::Zero;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde::Serialize;
use serde_json::json;
use serde_json::Value;
use tasm_lib::prelude::Digest;
use tasm_lib::triton_vm::prelude::BFieldCodec;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::sync::oneshot;
use tokio::sync::Mutex;
use tokio::sync::Notify;

use super::api;
use super::api::TransactionStatus;
use super::build;
use super::build::Draft;
use super::build::Recipient;
use super::build::Signer;
use super::keys::CoinTypeNode;
use super::keys::StateKey;
use super::prove::prove;
use super::prove::submit;
use super::prove::SubmitError;
use super::state::save;
use super::state::transaction_id;
use super::state::Accounts;
use super::state::Outcome;
use super::state::SentTransaction;
use super::state::WalletState;
use super::state::WalletUtxo;
use crate::driver::Driver;
use crate::driver::DriverError;
use crate::driver::RpcChain;
use crate::plugin::ConnectError;
use crate::plugin::Connection;

/// How long the wallet waits before it follows the chain again after it could
/// not, unless a notification comes first.
const RETRY_DELAY: Duration = Duration::from_secs(10);

/// How long the wallet waits for a contract to describe its coins.
const DESCRIBE_TIMEOUT: Duration = Duration::from_secs(2);

/// The longest request. The witness of a type script, in hex, is longer than
/// `axum` takes by default.
const MAX_REQUEST_LEN: usize = 64 << 20;

/// What a [`Wallet`] is given.
#[derive(Debug)]
pub struct Settings {
    pub network: Network,

    /// The height from which the wallet scans the chain.
    pub birthday: BlockHeight,

    /// What signs for the accounts of a 24-word phrase; none for an 18-word
    /// phrase.
    pub signer: Option<CoinTypeNode>,

    /// The state file, and the key it is encrypted under, if it is.
    pub state_path: PathBuf,
    pub state_key: Option<StateKey>,
}

/// A wallet that serves requests while it follows the chain.
#[derive(Debug)]
pub struct Wallet<C> {
    settings: Settings,
    client: C,
    inner: Mutex<Inner>,
    queue: mpsc::UnboundedSender<Job>,

    /// Notified when the wallet is to scan the chain again.
    rescan: Notify,
}

/// What requests, the chain and the prover change.
#[derive(Debug)]
struct Inner {
    driver: Driver<Accounts>,
    is_synced: bool,

    /// The transactions queued or being proven. Dropping the sender of one
    /// cancels it.
    unproven: HashMap<Digest, oneshot::Sender<()>>,
    proving: Option<Digest>,

    /// The contracts plugged in, by name.
    contracts: HashMap<String, Contract>,

    /// The contracts' transactions that lack the witnesses of the contracts'
    /// type scripts.
    drafts: HashMap<Digest, Draft>,

    /// The transactions that were not sent, each with its account and why.
    failed: Vec<(u32, SentTransaction, String)>,
}

/// What a contract registered.
#[derive(Debug)]
struct Contract {
    type_scripts: HashSet<Digest>,

    /// The client of the contract's server, if it has one.
    server: Option<HttpClient>,
}

/// A transaction to prove and submit.
#[derive(Debug)]
pub struct Job {
    id: Digest,
    witness: Box<PrimitiveWitness>,

    /// Resolves once the transaction is cancelled.
    cancelled: oneshot::Receiver<()>,
}

/// Why a request failed: a JSON-RPC error code, and a message for the user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Failure {
    code: i32,
    message: String,
}

impl Failure {
    const PARSE_ERROR: i32 = -32700;
    const METHOD_NOT_FOUND: i32 = -32601;
    const INVALID_PARAMS: i32 = -32602;
    const WALLET: i32 = -32000;

    fn new(code: i32, message: impl ToString) -> Self {
        Self {
            code,
            message: message.to_string(),
        }
    }

    /// A request the wallet understood and cannot fulfil.
    fn wallet(message: impl ToString) -> Self {
        Self::new(Self::WALLET, message)
    }
}

impl<C: RpcApi + Clone + Send + Sync + 'static> Wallet<C> {
    /// The wallet with the state of `driver`, for the node that `client` reads,
    /// and the queue for [`Wallet::prove_and_submit`].
    pub fn new(
        settings: Settings,
        client: C,
        driver: Driver<Accounts>,
    ) -> (Arc<Self>, mpsc::UnboundedReceiver<Job>) {
        let (queue, jobs) = mpsc::unbounded_channel();
        let wallet = Self {
            settings,
            client,
            inner: Mutex::new(Inner {
                driver,
                is_synced: false,
                unproven: HashMap::new(),
                proving: None,
                contracts: HashMap::new(),
                drafts: HashMap::new(),
                failed: vec![],
            }),
            queue,
            rescan: Notify::new(),
        };
        (Arc::new(wallet), jobs)
    }

    fn save(&self, driver: &Driver<Accounts>) -> io::Result<()> {
        let key = self.settings.state_key.as_ref();
        save(driver, &self.settings.state_path, key)
    }

    /// Save the state, and report if that fails. The next change saves it
    /// again, and after a restart the wallet reads from the chain what an older
    /// state lacks.
    fn save_or_report(&self, driver: &Driver<Accounts>) {
        if let Err(error) = self.save(driver) {
            eprintln!("neptune-defi-wallet: cannot save the state: {error}");
        }
    }

    /// Follow the chain, as the notifications on `connection` tell, until
    /// `neptune-defi` closes the connection.
    pub async fn follow(&self, connection: &mut Connection) -> Result<(), ConnectError> {
        loop {
            let result = self.catch_up().await;
            if let Err(error) = &result {
                eprintln!("neptune-defi-wallet: {error}");
            }
            tokio::select! {
                event = connection.next() => if event?.is_none() {
                    return Ok(());
                },
                () = self.rescan.notified() => {}
                () = tokio::time::sleep(RETRY_DELAY), if result.is_err() => {}
            }
        }
    }

    /// Apply the blocks up to the tip, and save the state after every batch.
    /// Requests are answered between batches. After a reorganization deeper
    /// than the driver follows, the wallet scans the chain again.
    async fn catch_up(&self) -> Result<(), DriverError> {
        let chain = RpcChain {
            client: self.client.clone(),
        };
        loop {
            let mut inner = self.inner.lock().await;
            let before = inner.driver.tip();
            let result = inner
                .driver
                .catch_up_batch(self.settings.birthday, &chain)
                .await;
            inner.is_synced = matches!(result, Ok(false));
            match result {
                Ok(_) => {}
                Err(error @ DriverError::TooDeep { .. }) => {
                    eprintln!("neptune-defi-wallet: {error}; scanning the chain again");
                    inner.restart();
                }
                Err(error) => return Err(error),
            }
            if inner.driver.tip() != before {
                self.save_or_report(&inner.driver);
            }
            if inner.is_synced {
                return Ok(());
            }
        }
    }

    /// Prove and submit the transactions of `jobs`, one after another, since
    /// one proof may take most of the machine's memory.
    ///
    /// A transaction is submitted once. If the node does not answer, the
    /// transaction counts as submitted until a block decides it.
    pub async fn prove_and_submit(&self, mut jobs: mpsc::UnboundedReceiver<Job>) {
        while let Some(job) = jobs.recv().await {
            {
                let mut inner = self.inner.lock().await;
                if !inner.unproven.contains_key(&job.id) {
                    continue;
                }
                inner.proving = Some(job.id);
            }

            // Dropping the future of `prove` kills the prover.
            let proven = tokio::select! {
                proven = prove(*job.witness, &self.client, self.settings.network) => proven,
                _ = job.cancelled => {
                    self.inner.lock().await.proving = None;
                    continue;
                }
            };

            let mut inner = self.inner.lock().await;
            inner.proving = None;
            inner.unproven.remove(&job.id);
            // The transaction may have been cancelled since it was proven.
            let Some((account, record)) = inner.driver.state().transaction(job.id) else {
                continue;
            };
            let record = record.clone();
            let failure = match proven {
                Err(error) => error.to_string(),
                Ok(transaction) => {
                    let persist = |driver: &Driver<Accounts>| self.save(driver);
                    match submit(&mut inner.driver, transaction, &self.client, persist).await {
                        Ok(()) => continue,
                        Err(error @ SubmitError::Unknown(_)) => {
                            eprintln!("neptune-defi-wallet: {}: {error}", job.id.to_hex());
                            continue;
                        }
                        Err(error) => error.to_string(),
                    }
                }
            };
            eprintln!("neptune-defi-wallet: {}: {failure}", job.id.to_hex());
            inner.driver.state_mut().release(job.id);
            inner.failed.push((account, record, failure));
            self.save_or_report(&inner.driver);
        }
    }

    async fn status(&self) -> api::Status {
        let node_height = self.client.height().await.ok();
        let inner = self.inner.lock().await;
        api::Status {
            network: self.settings.network,
            block: inner.driver.tip(),
            node_height: node_height.map(|response| response.height.value()),
            is_synced: inner.is_synced,
        }
    }

    async fn accounts(&self) -> Vec<api::Account> {
        let now = Timestamp::now();
        let inner = self.inner.lock().await;
        let accounts = inner.driver.state().shown();
        accounts
            .map(|(account, label, state)| api::Account {
                account,
                label: label.map(str::to_owned),
                available: balance(state, now).available,
            })
            .collect()
    }

    async fn create_account(
        &self,
        request: api::CreateAccountRequest,
    ) -> Result<api::CreatedAccount, Failure> {
        let mut inner = self.inner.lock().await;
        // The wallet may not have read yet that the last account has a history.
        inner.check_synced()?;
        if self.settings.signer.is_none() {
            return Err(Failure::wallet(
                "an 18-word phrase has one account; only a 24-word phrase has more",
            ));
        }
        let account = inner
            .driver
            .state_mut()
            .create(request.label)
            .ok_or_else(|| {
                Failure::wallet(
                    "the last account has received nothing yet; use that one, since a wallet \
                     restored from the phrase would not look for coins beyond it",
                )
            })?;
        self.save_or_report(&inner.driver);
        Ok(api::CreatedAccount { account })
    }

    async fn label_account(&self, request: api::LabelAccountRequest) -> Result<(), Failure> {
        let mut inner = self.inner.lock().await;
        let accounts = inner.driver.state_mut();
        if !accounts.set_label(request.account, request.label) {
            return Err(no_account(request.account));
        }
        self.save_or_report(&inner.driver);
        Ok(())
    }

    async fn balance(&self, request: api::AccountRequest) -> Result<api::Balance, Failure> {
        let mut balance = {
            let inner = self.inner.lock().await;
            balance(inner.account(request.account)?, Timestamp::now())
        };
        self.describe(balance.other_coins.iter_mut().collect())
            .await;
        Ok(balance)
    }

    /// Have the contracts that answer requests describe their coins among
    /// `coins`. A contract that does not answer in time leaves them without a
    /// description. The caller must not hold the lock.
    async fn describe(&self, mut coins: Vec<&mut api::OtherCoins>) {
        let servers: Vec<_> = self
            .inner
            .lock()
            .await
            .contracts
            .values()
            .filter_map(|contract| Some((contract.type_scripts.clone(), contract.server.clone()?)))
            .collect();
        for (type_scripts, server) in servers {
            let mut of_contract: Vec<_> = coins
                .iter_mut()
                .filter(|coins| type_scripts.contains(&coins.type_script_hash))
                .collect();
            if of_contract.is_empty() {
                continue;
            }
            let params = json!({ "coins": of_contract });
            let call = server.call("contract_describe", params);
            let Ok(Ok(result)) = tokio::time::timeout(DESCRIBE_TIMEOUT, call).await else {
                continue;
            };
            let descriptions: Vec<Option<String>> =
                serde_json::from_value(result).unwrap_or_default();
            if descriptions.len() == of_contract.len() {
                for (coins, description) in of_contract.iter_mut().zip(descriptions) {
                    coins.description = description;
                }
            }
        }
    }

    async fn receive(&self, request: api::AccountRequest) -> Result<api::Receive, Failure> {
        let inner = self.inner.lock().await;
        let scanner = inner.account(request.account)?.scanner();
        Ok(api::Receive {
            address: scanner.receiving_address(self.settings.network),
        })
    }

    async fn send(&self, request: api::SendRequest) -> Result<api::Sent, Failure> {
        let network = self.settings.network;
        let payments = request
            .payments
            .into_iter()
            .map(|payment| {
                Recipient::parse(&payment.address, network)
                    .map(|recipient| (recipient, payment.amount.into()))
                    .map_err(|error| Failure::wallet(format!("invalid address: {error}")))
            })
            .collect::<Result<_, _>>()?;

        let mut inner = self.inner.lock().await;
        inner.check_synced()?;
        let witness = build::send(
            inner.account_mut(request.account)?,
            self.signer(request.account),
            &self.client,
            payments,
            request.fee.map(NativeCurrencyAmount::from),
            network,
        )
        .await
        .map_err(Failure::wallet)?;
        self.enqueue(&mut inner, witness)
    }

    async fn consolidate(&self, request: api::ConsolidateRequest) -> Result<api::Sent, Failure> {
        let mut inner = self.inner.lock().await;
        inner.check_synced()?;
        let witness = build::consolidate(
            inner.account_mut(request.account)?,
            self.signer(request.account),
            &self.client,
            request.fee.map(NativeCurrencyAmount::from),
            self.settings.network,
        )
        .await
        .map_err(Failure::wallet)?;
        self.enqueue(&mut inner, witness)
    }

    /// Plug a contract in, in the place of the one of the same name, if any.
    async fn register(&self, request: api::RegisterRequest) -> Result<(), Failure> {
        // ponytail: a contract that has the cookie can do all the wallet can, so
        // these checks catch mistakes, not attacks.
        let mut inner = self.inner.lock().await;
        for type_script in &request.type_scripts {
            if is_known_type_script(*type_script) {
                return Err(Failure::wallet(
                    "NPT and time locks are the wallet's own, not a contract's",
                ));
            }
            let taken = inner.contracts.iter().find(|(name, contract)| {
                **name != request.contract && contract.type_scripts.contains(type_script)
            });
            if let Some((name, _)) = taken {
                return Err(Failure::wallet(format!(
                    "the contract {name} registered type script {}",
                    type_script.to_hex()
                )));
            }
        }
        let server = match request.server {
            None => None,
            Some(server) if server.token.bytes().all(|byte| byte.is_ascii_graphic()) => {
                let url = format!("http://127.0.0.1:{}", server.port);
                Some(HttpClient::with_bearer_token(url, &server.token))
            }
            Some(_) => {
                return Err(Failure::wallet(
                    "the token has characters that an HTTP header cannot carry",
                ))
            }
        };
        let contract = Contract {
            type_scripts: request.type_scripts.into_iter().collect(),
            server,
        };
        inner.contracts.insert(request.contract, contract);
        Ok(())
    }

    async fn utxos(&self, request: api::UtxosRequest) -> Result<Vec<api::ContractUtxo>, Failure> {
        let inner = self.inner.lock().await;
        inner.check_synced()?;
        let type_scripts = inner.type_scripts(&request.contract)?;
        let state = inner.driver.state().first();
        let spendable = build::spendable_by_contract(
            state.utxos(),
            &state.reserved(),
            Timestamp::now(),
            &type_scripts,
        );
        Ok(spendable
            .into_iter()
            .map(|utxo| api::ContractUtxo {
                id: utxo.id(),
                coins: utxo.utxo.coins().iter().map(Into::into).collect(),
            })
            .collect())
    }

    /// Build a contract's transaction, which then waits for the witnesses of
    /// its type scripts.
    async fn transact(&self, request: api::TransactRequest) -> Result<api::Drafted, Failure> {
        let mut inner = self.inner.lock().await;
        inner.check_synced()?;
        let type_scripts = inner.type_scripts(&request.contract)?;
        // ponytail: every contract uses account 0 until the user connects each one
        // to an account.
        let draft = build::transact(
            inner.driver.state_mut().first_mut(),
            self.signer(0),
            &self.client,
            request,
            &type_scripts,
            self.settings.network,
        )
        .await
        .map_err(Failure::wallet)?;
        let id = transaction_id(&draft.witness.kernel);
        let drafted = api::Drafted {
            id,
            kernel: draft.witness.kernel.encode().into(),
            salted_inputs: draft.witness.input_utxos.encode().into(),
            salted_outputs: draft.witness.output_utxos.encode().into(),
        };
        inner.drafts.insert(id, draft);
        Ok(drafted)
    }

    /// Queue a contract's transaction, now that its witnesses are here. If they
    /// do not make it valid, it goes on waiting.
    async fn complete(&self, request: api::ProveRequest) -> Result<api::Sent, Failure> {
        let missing = || Failure::wallet("there is no such transaction that lacks witnesses");
        let witnesses = request
            .witnesses
            .iter()
            .map(|witness| TypeScriptAndWitness::decode(&witness.0).map(|witness| *witness))
            .collect::<Result<_, _>>()
            .map_err(|error| Failure::wallet(format!("not a type script and witness: {error}")))?;

        // The type scripts run without the lock, since they are the
        // contract's and may take long. Meanwhile the transaction may be
        // cancelled, or completed by another request.
        let draft = self.inner.lock().await.drafts.get(&request.id).cloned();
        let witness = draft
            .ok_or_else(missing)?
            .complete(witnesses)
            .await
            .map_err(Failure::wallet)?;

        let mut inner = self.inner.lock().await;
        inner.drafts.remove(&request.id).ok_or_else(missing)?;
        self.enqueue(&mut inner, witness)
    }

    fn signer(&self, account: u32) -> Option<Signer<'_>> {
        let node = self.settings.signer.as_ref()?;
        Some(Signer { node, account })
    }

    /// Queue the transaction of `witness`, which the state has just recorded.
    fn enqueue(&self, inner: &mut Inner, witness: PrimitiveWitness) -> Result<api::Sent, Failure> {
        let id = transaction_id(&witness.kernel);
        let sent = api::Sent {
            id,
            fee: witness.kernel.fee.into(),
            retirement: witness.kernel.earliest_retirement(),
        };
        let (cancel, cancelled) = oneshot::channel();
        let job = Job {
            id,
            witness: Box::new(witness),
            cancelled,
        };
        if self.queue.send(job).is_err() {
            inner.driver.state_mut().release(id);
            return Err(Failure::wallet("the wallet is stopping"));
        }
        inner.unproven.insert(id, cancel);
        Ok(sent)
    }

    /// Cancel a transaction that was not submitted. Submitting a transaction
    /// holds the lock, so one that is cancelled is never submitted.
    async fn cancel(&self, request: api::CancelRequest) -> Result<(), Failure> {
        let mut inner = self.inner.lock().await;
        let Some((_, transaction)) = inner.driver.state().transaction(request.id) else {
            return Err(Failure::wallet("there is no such transaction to cancel"));
        };
        if transaction.submitted {
            return Err(Failure::wallet(
                "the transaction was submitted, so it can no longer be cancelled",
            ));
        }
        inner.driver.state_mut().release(request.id);
        inner.unproven.remove(&request.id);
        inner.drafts.remove(&request.id);
        Ok(())
    }

    async fn history(&self, request: api::HistoryRequest) -> Result<api::History, Failure> {
        let mut history = self
            .inner
            .lock()
            .await
            .history(request.account, request.page)?;
        let received = history
            .received
            .iter_mut()
            .flat_map(|received| &mut received.other_coins);
        let paid = history
            .transactions
            .iter_mut()
            .flat_map(|transaction| &mut transaction.payments)
            .flat_map(|payment| &mut payment.other_coins);
        self.describe(received.chain(paid).collect()).await;
        Ok(history)
    }

    /// Scan the chain again from the birthday, and keep the transactions.
    async fn rescan(&self) {
        let mut inner = self.inner.lock().await;
        inner.restart();
        self.save_or_report(&inner.driver);
        self.rescan.notify_one();
    }

    /// The result of the method `method` with parameters `params`.
    async fn call(&self, method: &str, params: Value) -> Result<Value, Failure> {
        let result = match method {
            "defi_status" => {
                let NoParams {} = parse(params)?;
                json!(self.status().await)
            }
            "defi_accounts" => {
                let NoParams {} = parse(params)?;
                json!(self.accounts().await)
            }
            "defi_createAccount" => json!(self.create_account(parse(params)?).await?),
            "defi_labelAccount" => {
                self.label_account(parse(params)?).await?;
                json!({})
            }
            "defi_balance" => json!(self.balance(parse(params)?).await?),
            "defi_receive" => json!(self.receive(parse(params)?).await?),
            "defi_send" => json!(self.send(parse(params)?).await?),
            "defi_consolidate" => json!(self.consolidate(parse(params)?).await?),
            "defi_cancel" => {
                self.cancel(parse(params)?).await?;
                json!({})
            }
            "defi_history" => json!(self.history(parse(params)?).await?),
            "defi_rescan" => {
                let NoParams {} = parse(params)?;
                self.rescan().await;
                json!({})
            }
            "defi_register" => {
                self.register(parse(params)?).await?;
                json!({})
            }
            "defi_utxos" => json!(self.utxos(parse(params)?).await?),
            "defi_transact" => json!(self.transact(parse(params)?).await?),
            "defi_prove" => json!(self.complete(parse(params)?).await?),
            _ => {
                return Err(Failure::new(
                    Failure::METHOD_NOT_FOUND,
                    format!("there is no method {method}"),
                ))
            }
        };
        Ok(result)
    }

    /// Serve the JSON-RPC interface on `listener` to the clients whose bearer
    /// token is `token`.
    pub async fn serve(self: Arc<Self>, listener: TcpListener, token: &str) -> io::Result<()> {
        let authorization: Arc<str> = format!("Bearer {token}").into();
        let app = Router::new()
            .route("/", post(handle))
            .layer(DefaultBodyLimit::max(MAX_REQUEST_LEN))
            .with_state((self, authorization));
        axum::serve(listener, app).await
    }
}

impl Inner {
    /// Forget the blocks applied, so that the wallet scans the chain again.
    fn restart(&mut self) {
        self.driver.state_mut().forget_blocks();
        self.driver.restart();
        self.is_synced = false;
    }

    /// A wallet that has not caught up may take a spent UTXO for an unspent
    /// one.
    fn check_synced(&self) -> Result<(), Failure> {
        if self.is_synced {
            Ok(())
        } else {
            Err(Failure::wallet(
                "the wallet has not caught up with the chain yet",
            ))
        }
    }

    fn account(&self, number: u32) -> Result<&WalletState, Failure> {
        self.driver
            .state()
            .account(number)
            .ok_or_else(|| no_account(number))
    }

    fn account_mut(&mut self, number: u32) -> Result<&mut WalletState, Failure> {
        self.driver
            .state_mut()
            .account_mut(number)
            .ok_or_else(|| no_account(number))
    }

    /// The type scripts that the contract `name` registered.
    fn type_scripts(&self, name: &str) -> Result<HashSet<Digest>, Failure> {
        self.contracts
            .get(name)
            .map(|contract| contract.type_scripts.clone())
            .ok_or_else(|| Failure::wallet(format!("the contract {name} is not registered")))
    }

    fn history(&self, account: u32, page: usize) -> Result<api::History, Failure> {
        let skip = page.saturating_mul(api::PAGE_SIZE);
        let state = self.account(account)?;
        let confirmed_in: Vec<_> = state
            .transactions()
            .iter()
            .filter_map(|transaction| transaction.outcome)
            .filter(|(outcome, _)| *outcome == Outcome::Confirmed)
            .map(|(_, block)| block)
            .collect();
        let received = state
            .utxos()
            .iter()
            .rev()
            .skip(skip)
            .take(api::PAGE_SIZE)
            .map(|utxo| {
                let key = state.scanner().key_for(utxo.utxo.lock_script_hash());
                let is_change_key =
                    key.is_some_and(|(key_type, ..)| key_type == KeyType::ViewingAddress);
                api::Received {
                    amount: utxo.utxo.get_native_currency_amount().into(),
                    other_coins: by_type_script(utxo.other_coins()),
                    block: utxo.found_in,
                    spent_in: utxo.spent_in,
                    release_date: utxo.utxo.release_date(),
                    is_change: is_change_key && confirmed_in.contains(&utxo.found_in),
                }
            })
            .collect();

        let recorded = state
            .transactions()
            .iter()
            .map(|transaction| (transaction, self.status_of(transaction)));
        let of_account = self.failed.iter().filter(|(of, ..)| *of == account);
        let failed = of_account.map(|(_, transaction, reason)| {
            let reason = reason.clone();
            (transaction, TransactionStatus::Failed { reason })
        });
        let mut transactions: Vec<_> = recorded.chain(failed).collect();
        transactions.sort_by_key(|(transaction, _)| std::cmp::Reverse(transaction.timestamp));
        let transactions = transactions
            .into_iter()
            .skip(skip)
            .take(api::PAGE_SIZE)
            .map(|(transaction, status)| api::Transaction {
                id: transaction.id(),
                payments: transaction
                    .payments
                    .iter()
                    .map(|payment| api::Paid {
                        address: payment.address.clone(),
                        amount: payment.amount.into(),
                        other_coins: by_type_script(&payment.other_coins),
                    })
                    .collect(),
                contract: transaction.contract.clone(),
                fee: transaction.fee.into(),
                timestamp: transaction.timestamp,
                retirement: transaction.retirement,
                status,
            })
            .collect();

        Ok(api::History {
            received,
            transactions,
        })
    }

    fn status_of(&self, transaction: &SentTransaction) -> TransactionStatus {
        match transaction.outcome {
            Some((Outcome::Confirmed, block)) => TransactionStatus::Confirmed { block },
            Some((Outcome::Conflicted, block)) => TransactionStatus::Conflicted { block },
            Some((Outcome::Retired, block)) => TransactionStatus::Retired { block },
            None if transaction.submitted => TransactionStatus::Submitted,
            None if self.proving == Some(transaction.id()) => TransactionStatus::Proving,
            None if self.drafts.contains_key(&transaction.id()) => TransactionStatus::Drafted,
            None => TransactionStatus::Queued,
        }
    }
}

fn no_account(number: u32) -> Failure {
    Failure::wallet(format!("there is no account {number}"))
}

/// The states of `coins` by type script, in the order the type scripts appear.
fn by_type_script<'a>(coins: impl IntoIterator<Item = &'a Coin>) -> Vec<api::OtherCoins> {
    let mut all: Vec<api::OtherCoins> = vec![];
    for coin in coins {
        let state = coin.state.clone().into();
        match all
            .iter_mut()
            .find(|coins| coins.type_script_hash == coin.type_script_hash)
        {
            Some(coins) => coins.states.push(state),
            None => all.push(api::OtherCoins {
                type_script_hash: coin.type_script_hash,
                states: vec![state],
                description: None,
            }),
        }
    }
    all
}

/// The balance of `state` at `now`.
fn balance(state: &WalletState, now: Timestamp) -> api::Balance {
    let reserved = state.reserved();
    let mut available = NativeCurrencyAmount::zero();
    let mut time_locked = NativeCurrencyAmount::zero();
    let mut unconfirmed = NativeCurrencyAmount::zero();
    let mut with_other_coins = NativeCurrencyAmount::zero();
    let unspent = || state.utxos().iter().filter(|utxo| utxo.spent_in.is_none());
    for utxo in unspent() {
        let sum = if utxo.other_coins().next().is_some() {
            &mut with_other_coins
        } else if reserved.contains(&utxo.absolute_index_set) {
            &mut unconfirmed
        } else if utxo.utxo.can_spend_at(now) {
            &mut available
        } else {
            &mut time_locked
        };
        *sum += utxo.utxo.get_native_currency_amount();
    }
    api::Balance {
        available: available.into(),
        time_locked: time_locked.into(),
        unconfirmed: unconfirmed.into(),
        with_other_coins: with_other_coins.into(),
        other_coins: by_type_script(unspent().flat_map(WalletUtxo::other_coins)),
    }
}

/// The parameters of a method that takes none.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NoParams {}

/// The parameters `params`, an array, an object, or null if there are none.
fn parse<P: DeserializeOwned>(params: Value) -> Result<P, Failure> {
    let params = if params.is_null() { json!([]) } else { params };
    serde_json::from_value(params).map_err(|error| Failure::new(Failure::INVALID_PARAMS, error))
}

#[derive(Deserialize)]
struct Request {
    method: String,
    #[serde(default)]
    params: Value,
    #[serde(default)]
    id: Value,
}

/// Answer one request, if it carries the cookie.
///
/// A web page that the user visits can post to the wallet's port, but cannot
/// know the cookie.
async fn handle<C: RpcApi + Clone + Send + Sync + 'static>(
    State((wallet, authorization)): State<(Arc<Wallet<C>>, Arc<str>)>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let is_authorized = headers
        .get(AUTHORIZATION)
        .is_some_and(|value| value.as_bytes() == authorization.as_bytes());
    if !is_authorized {
        return StatusCode::UNAUTHORIZED.into_response();
    }

    let (id, result) = match serde_json::from_slice::<Request>(&body) {
        Ok(request) => (
            request.id,
            wallet.call(&request.method, request.params).await,
        ),
        Err(error) => (Value::Null, Err(Failure::new(Failure::PARSE_ERROR, error))),
    };
    let response = match result {
        Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
        Err(error) => json!({ "jsonrpc": "2.0", "id": id, "error": error }),
    };
    Json(response).into_response()
}

#[cfg(test)]
mod tests {
    use neptune_consensus::proof_abstractions::tasm::program::TritonProgram;
    use neptune_consensus::type_scripts::native_currency::NativeCurrency;
    use neptune_rpc_api::model::common::RpcBFieldElements;

    use super::*;
    use crate::driver::ChainState;
    use crate::vault::Vault;
    use crate::wallet::build::spendable;
    use crate::wallet::scan::tests::account;
    use crate::wallet::scan::tests::block;
    use crate::wallet::scan::tests::pay_coins;
    use crate::wallet::scan::Scanner;
    use crate::wallet::state::load;

    /// The wallet keeps a UTXO with a coin that `neptune-core` does not know,
    /// also after a restart, reports its coins apart from the NPT it can spend,
    /// and never spends it. Its spend is noticed, and undone by a
    /// reorganization. A UTXO with a malformed NPT coin is not the wallet's.
    #[test]
    fn coins_that_neptune_core_does_not_know_are_kept_and_not_spent() {
        let scanner = || {
            let (seed_manager, public_keys) = account();
            Scanner::ml_dsa(seed_manager, public_keys, 3)
        };
        let npt = |n| Coin::new_native_currency(NativeCurrencyAmount::coins(n));
        let vnpt = |n| Vault::vnpt().token(NativeCurrencyAmount::coins(n));
        let foreign = Coin {
            type_script_hash: rand::random(),
            state: vec![],
        };
        let malformed = Coin {
            type_script_hash: NativeCurrency.hash(),
            state: vec![],
        };
        let payments = [
            vec![npt(1)],
            vec![vnpt(2)],
            vec![npt(4), vnpt(3), foreign.clone()],
            vec![malformed.clone()],
            vec![malformed, vnpt(5)],
        ]
        .map(|coins| pay_coins(KeyType::Generation, 0, true, coins));
        let created = block(1, 0, payments.into(), vec![]);

        let mut state = Accounts::single(scanner());
        state.apply(&created);
        let path = std::env::temp_dir().join(format!("{:016x}", rand::random::<u64>()));
        save(&Driver::new(state, 10), &path, None).unwrap();
        let accounts = Accounts::single(scanner());
        let mut driver = load(&path, None, accounts, 10).unwrap().unwrap();
        std::fs::remove_file(&path).unwrap();
        let state = driver.state_mut().first_mut();
        assert_eq!(3, state.utxos().len());

        let now = Timestamp::now();
        let zero = NativeCurrencyAmount::zero();
        let before = balance(state, now);
        let vnpt_coins = |amounts: &[u32]| api::OtherCoins {
            type_script_hash: Vault::vnpt().hash(),
            states: amounts
                .iter()
                .map(|n| RpcBFieldElements(vnpt(*n).state))
                .collect(),
            description: None,
        };
        let foreign_coins = api::OtherCoins {
            type_script_hash: foreign.type_script_hash,
            states: vec![RpcBFieldElements(vec![])],
            description: None,
        };
        assert_eq!(
            api::Balance {
                available: NativeCurrencyAmount::coins(1).into(),
                time_locked: zero.into(),
                unconfirmed: zero.into(),
                with_other_coins: NativeCurrencyAmount::coins(4).into(),
                other_coins: vec![vnpt_coins(&[2, 3]), foreign_coins],
            },
            before
        );
        let json = serde_json::to_string(&before).unwrap();
        assert_eq!(before, serde_json::from_str(&json).unwrap());

        let spendable = spendable(state.utxos(), &state.reserved(), now);
        assert_eq!(1, spendable.len());
        assert_eq!(None, spendable[0].other_coins().next());

        let mixed = state.utxos()[2].absolute_index_set;
        state.apply(&block(2, 10, vec![], vec![mixed]));
        let after = balance(state, now);
        assert_eq!(zero, after.with_other_coins.0);
        assert_eq!(vec![vnpt_coins(&[2])], after.other_coins);
        state.roll_back_to(created.id);
        assert_eq!(before, balance(state, now));
    }
}
