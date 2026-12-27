//! The wallet as a service: it follows the chain, serves the JSON-RPC interface
//! of [`super::api`], and proves and submits the transactions it is asked for,
//! one at a time.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use neptune_consensus::transaction::primitive_witness::PrimitiveWitness;
use neptune_consensus::transaction::utxo::Coin;
use neptune_consensus::type_scripts::known_type_scripts::is_known_type_script;
use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;
use neptune_consensus::type_scripts::TypeScriptAndWitness;
use neptune_primitives::block_height::BlockHeight;
use neptune_primitives::mast_hash::MastHash;
use neptune_primitives::network::Network;
use neptune_primitives::timestamp::Timestamp;
use neptune_rpc_api::api::client::transport::Transport;
use neptune_rpc_api::api::rpc::RpcApi;
use neptune_wallet::address::KeyType;
use num_traits::Zero;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde::Serialize;
use serde_json::json;
use serde_json::Value;
use tasm_lib::prelude::Digest;
use tasm_lib::prelude::Tip5;
use tasm_lib::triton_vm::prelude::bfe;
use tasm_lib::triton_vm::prelude::BFieldCodec;
use tasm_lib::triton_vm::prelude::BFieldElement;
use tokio::io::BufReader;
use tokio::net::TcpListener;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::sync::oneshot;
use tokio::sync::Mutex;
use tokio::sync::Notify;
use zeroize::Zeroizing;

use super::api;
use super::api::TransactionStatus;
use super::approval::Approver;
use super::build;
use super::build::Draft;
use super::build::Recipient;
use super::build::Signer;
use super::client;
use super::keys::CoinTypeNode;
use super::keys::LockHash;
use super::keys::StateKey;
use super::methods;
use super::methods::plain;
use super::prove::advance;
use super::prove::prove;
use super::prove::submit;
use super::prove::Kept;
use super::prove::ProveError;
use super::prove::SubmitError;
use super::screens;
use super::session;
use super::session::Answerer;
use super::session::Asker;
use super::session::CallError;
use super::session::DappSession;
use super::session::Sessions;
use super::state::save;
use super::state::transaction_id;
use super::state::Accounts;
use super::state::Connection;
use super::state::Outcome;
use super::state::SentTransaction;
use super::state::WalletState;
use super::state::WalletUtxo;
use crate::cookie;
use crate::cookie::Cookie;
use crate::driver::Driver;
use crate::driver::DriverError;
use crate::driver::RpcChain;
use crate::plugin;
use crate::plugin::cookie_hex;
use crate::plugin::read_line;
use crate::plugin::send;
use crate::plugin::server::ACCEPT_RETRY_DELAY;
use crate::plugin::ConnectError;
use crate::plugin::Event;
use crate::plugin::Requester;

/// How long the wallet waits before it follows the chain again after it could
/// not, unless a notification comes first.
const RETRY_DELAY: Duration = Duration::from_secs(10);

/// How long after its draft a dapp's transaction is dropped unless the user
/// approved it. Of the 115 minutes after which a node no longer admits the
/// transaction, at least 85 are left to prove it.
pub const APPROVAL_LIMIT: Timestamp = Timestamp::minutes(30);

/// How long the wallet waits for a dapp to describe its coins, or to register once
/// it is connected.
const DAPP_TIMEOUT: Duration = Duration::from_secs(2);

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

    /// What checks that the user typed the password, if the key file is
    /// encrypted. The password authorizes what spends.
    pub approver: Option<Approver>,

    /// How long after its draft a dapp's transaction is dropped unless the
    /// user approved it, [`APPROVAL_LIMIT`] but in tests.
    pub approval_limit: Timestamp,
}

/// A wallet that serves requests while it follows the chain.
#[derive(Debug)]
pub struct Wallet<C> {
    settings: Settings,
    client: C,
    inner: Mutex<Inner>,
    queue: mpsc::UnboundedSender<Job>,

    /// Notified when there may be blocks to apply.
    blocks: Notify,

    /// Notified when the wallet caught up, so the tip may have moved.
    tip_moved: Notify,

    /// The dapps' sessions.
    sessions: std::sync::Mutex<Sessions>,

    /// What sends requests to the dapps, while [`Self::follow`] has a connection to
    /// `neptune-defi`.
    requester: std::sync::Mutex<Option<Requester>>,

    /// Taken from the settings.
    approver: Option<std::sync::Mutex<Approver>>,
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

    /// The dapps' transactions that wait for witnesses or for approval.
    waiting: HashMap<Digest, Waiting>,

    /// The transactions that were not sent, each with its account and why.
    failed: Vec<(u32, SentTransaction, String)>,
}

/// A dapp's transaction that waits for witnesses or for approval.
#[derive(Debug)]
struct Waiting {
    dapp: String,
    account: u32,
    draft: Draft,

    /// The transaction with its witnesses, and valid, once the dapp gave
    /// them. Then it waits for approval.
    witness: Option<PrimitiveWitness>,

    /// The MAST hash of the kernel, which the witnesses do not change.
    mast_hash: Digest,
    summary: api::Summary,
    note: Option<String>,
    expires: Timestamp,
}

impl Waiting {
    fn is_of(&self, connection: &Connection) -> bool {
        self.dapp == connection.dapp && self.account == connection.account
    }
}

/// The hash of a token: that of its hex digits, one element each.
fn token_hash(token: &Cookie) -> Digest {
    let hex = cookie_hex(token);
    let elements: Vec<_> = hex.bytes().map(|byte| bfe!(byte)).collect();
    Tip5::hash_varlen(&elements)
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Failure {
    code: i32,
    message: String,
}

impl Failure {
    pub fn code(&self) -> i32 {
        self.code
    }

    pub const PARSE_ERROR: i32 = -32700;
    pub const METHOD_NOT_FOUND: i32 = -32601;
    pub const INVALID_PARAMS: i32 = -32602;

    /// The request was understood and cannot be fulfilled.
    pub const REFUSED: i32 = -32000;

    /// The request takes the password, and nothing was done.
    pub const PASSWORD_NEEDED: i32 = -32001;

    pub fn new(code: i32, message: impl ToString) -> Self {
        Self {
            code,
            message: message.to_string(),
        }
    }

    /// A request the wallet understood and cannot fulfil.
    fn wallet(message: impl ToString) -> Self {
        Self::new(Self::REFUSED, message)
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl<C: Transport + Clone + Send + Sync + 'static> Wallet<C> {
    /// The wallet with the state of `driver`, for the node that `client` reads,
    /// and the queue for [`Wallet::prove_and_submit`].
    pub fn new(
        mut settings: Settings,
        client: C,
        driver: Driver<Accounts>,
    ) -> (Arc<Self>, mpsc::UnboundedReceiver<Job>) {
        let (queue, jobs) = mpsc::unbounded_channel();
        let wallet = Self {
            approver: settings.approver.take().map(std::sync::Mutex::new),
            settings,
            client,
            inner: Mutex::new(Inner {
                driver,
                is_synced: false,
                unproven: HashMap::new(),
                proving: None,
                waiting: HashMap::new(),
                failed: vec![],
            }),
            queue,
            blocks: Notify::new(),
            tip_moved: Notify::new(),
            sessions: std::sync::Mutex::default(),
            requester: std::sync::Mutex::default(),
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

    /// Save the state, which the user's request changed, and fail if that fails.
    fn persist(&self, driver: &Driver<Accounts>) -> Result<(), Failure> {
        self.save(driver).map_err(|error| {
            Failure::wallet(format!(
                "the change holds only until the wallet stops, since it cannot be saved: {error}"
            ))
        })
    }

    /// Follow the chain, as the notifications on `connection` tell, until
    /// `neptune-defi` closes the connection.
    pub async fn follow(
        self: &Arc<Self>,
        connection: &mut plugin::Connection,
    ) -> Result<(), ConnectError> {
        *self.requester.lock().unwrap() = Some(connection.requester());
        let listening = async {
            while let Some(event) = connection.next().await? {
                match event {
                    Event::Request(request) => {
                        session::answer(self, request, connection.requester());
                    }
                    Event::Notification(_) | Event::Lagged(_) => self.blocks.notify_one(),
                }
            }
            Ok(())
        };
        let following = async {
            loop {
                let result = self.catch_up().await;
                match &result {
                    Ok(()) => self.tip_moved.notify_one(),
                    Err(error) => eprintln!("neptune-defi-wallet: {error}"),
                }
                tokio::select! {
                    () = self.blocks.notified() => {}
                    () = tokio::time::sleep(RETRY_DELAY), if result.is_err() => {}
                }
            }
        };
        tokio::select! {
            result = listening => result,
            () = following => unreachable!("following the chain does not end"),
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
    /// If the node does not answer, a transaction counts as submitted until a
    /// block decides it. Between transactions, those submitted are brought to
    /// a new tip and submitted again, as `advance_kept` does.
    pub async fn prove_and_submit(&self, mut jobs: mpsc::UnboundedReceiver<Job>) {
        loop {
            let job = tokio::select! {
                job = jobs.recv() => match job {
                    Some(job) => job,
                    None => return,
                },
                () = self.tip_moved.notified() => {
                    self.advance_kept().await;
                    continue;
                }
            };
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
                Ok(kept) => {
                    let persist = |driver: &Driver<Accounts>| self.save(driver);
                    let transaction = kept.transaction.clone();
                    match submit(&mut inner.driver, transaction, &self.client, persist).await {
                        Ok(()) => {
                            inner.keep(job.id, kept);
                            self.save_or_report(&inner.driver);
                            continue;
                        }
                        Err(error @ SubmitError::Unknown(_)) => {
                            eprintln!("neptune-defi-wallet: {}: {error}", job.id.to_hex());
                            inner.keep(job.id, kept);
                            self.save_or_report(&inner.driver);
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

    /// Forget the kept transactions that a block decided, and bring each other
    /// one to the tip, if it is behind, and submit it again. One that cannot be
    /// brought to the tip is tried again after the next block.
    async fn advance_kept(&self) {
        let kept: Vec<_> = {
            let mut inner = self.inner.lock().await;
            let mut dropped = false;
            let mut kept = vec![];
            for record in inner.driver.state_mut().transactions_mut() {
                match (&record.outcome, &record.proven) {
                    (Some(_), Some(_)) => {
                        record.proven = None;
                        dropped = true;
                    }
                    (None, Some(proven)) => kept.push((record.id(), (**proven).clone())),
                    _ => {}
                }
            }
            if dropped {
                self.save_or_report(&inner.driver);
            }
            kept
        };
        let network = self.settings.network;
        for (id, old) in kept {
            let fail = |error: &dyn fmt::Display| {
                eprintln!(
                    "neptune-defi-wallet: {}: cannot bring it to the tip: {error}",
                    id.to_hex()
                );
            };
            let new = match advance(&old, &self.client, network).await {
                Ok(Some(new)) => new,
                Ok(None) => continue,
                Err(error @ ProveError::Reorganized) => {
                    fail(&error);
                    let mut inner = self.inner.lock().await;
                    inner.keep_none(id);
                    self.save_or_report(&inner.driver);
                    continue;
                }
                Err(error) => {
                    fail(&error);
                    continue;
                }
            };
            match new.transaction.clone().try_into() {
                Ok(transaction) => match self.client.submit_transaction(transaction).await {
                    Ok(response) if response.success => {
                        eprintln!(
                            "neptune-defi-wallet: {}: brought to the tip and submitted again",
                            id.to_hex()
                        );
                    }
                    Ok(_) => fail(&"the node is shutting down"),
                    Err(error) => fail(&error),
                },
                Err(error) => fail(&error),
            }
            let mut inner = self.inner.lock().await;
            inner.keep(id, new);
            self.save_or_report(&inner.driver);
        }
    }

    async fn status(&self) -> api::Status {
        let node_height = self.client.height().await.ok();
        let tip_time = self.client.tip_header().await.ok();
        let tip_time = tip_time.map(|response| response.header.timestamp);
        let peers = node_peers(&self.client).await;
        let node_height = node_height.map(|response| response.height.value());
        let inner = self.inner.lock().await;
        api::Status {
            ready: api::readiness(
                inner.is_synced,
                node_height,
                peers.as_deref(),
                tip_time,
                Timestamp::now(),
            ),
            network: self.settings.network,
            block: inner.driver.tip(),
            node_height,
            tip_time,
            peers,
            is_synced: inner.is_synced,
            needs_password: self.approver.is_some(),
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
        self.describe(request.account, balance.other_coins.iter_mut().collect())
            .await;
        // A dapp that describes its coins reports them under `constrained`.
        balance
            .other_coins
            .retain(|coins| coins.description.is_none());
        balance
            .constrained
            .extend(self.dapps_constrained(request.account).await);
        Ok(balance)
    }

    /// What the dapps connected to `account` hold for it under a condition. A
    /// dapp that does not answer in time adds nothing. The caller must not hold
    /// the lock.
    async fn dapps_constrained(&self, account: u32) -> Vec<api::Constrained> {
        let dapps: Vec<_> = {
            let inner = self.inner.lock().await;
            let connections = inner.driver.state().connections.iter();
            let of_account = connections.filter(|connection| connection.account == account);
            of_account
                .map(|connection| connection.dapp.clone())
                .collect()
        };
        let mut constrained = vec![];
        for dapp in dapps {
            let call = self.ask_dapp(&dapp, account, "dapp_constrained", json!([]));
            let Ok(Ok(result)) = tokio::time::timeout(DAPP_TIMEOUT, call).await else {
                continue;
            };
            let rows: Vec<api::Constrained> = serde_json::from_value(result).unwrap_or_default();
            constrained.extend(rows.into_iter().map(|row| api::Constrained {
                what: format!("{dapp}: {}", plain(&row.what)),
                ..row
            }));
        }
        constrained
    }

    /// The result of the method `method` of the dapp `dapp`, connected to
    /// `account`, for the user's client.
    async fn ask_dapp(
        &self,
        dapp: &str,
        account: u32,
        method: &str,
        params: Value,
    ) -> Result<Value, Failure> {
        let token = self.token(dapp, account).await.map_err(Failure::wallet)?;
        let requester = self.requester.lock().unwrap().clone();
        let requester =
            requester.ok_or_else(|| Failure::wallet("not connected to neptune-defi yet"))?;
        let asking = async {
            let session = DappSession::open_with_dapp(requester, token, dapp, account).await?;
            session.call(method, params).await
        };
        asking.await.map_err(|error| match error {
            CallError::Refused(Failure { code, message }) => Failure::new(code, plain(&message)),
            CallError::Unanswered(reason) => Failure::wallet(format!(
                "no answer from the dapp {dapp}; is it running? {}",
                plain(&reason)
            )),
        })
    }

    /// Have the dapps connected to `account` describe their coins among `coins`. A
    /// dapp that does not answer in time leaves them without a description. The
    /// caller must not hold the lock.
    async fn describe(&self, account: u32, mut coins: Vec<&mut api::OtherCoins>) {
        let dapps: Vec<_> = self
            .inner
            .lock()
            .await
            .driver
            .state()
            .connections
            .iter()
            .filter(|connection| connection.account == account)
            .map(|connection| (connection.type_scripts.clone(), connection.dapp.clone()))
            .collect();
        for (type_scripts, dapp) in dapps {
            let mut of_dapp: Vec<_> = coins
                .iter_mut()
                .filter(|coins| type_scripts.contains(&coins.type_script_hash))
                .collect();
            if of_dapp.is_empty() {
                continue;
            }
            let params = json!({ "coins": of_dapp });
            let call = self.ask_dapp(&dapp, account, "dapp_describe", params);
            let Ok(Ok(result)) = tokio::time::timeout(DAPP_TIMEOUT, call).await else {
                continue;
            };
            let descriptions: Vec<Option<String>> =
                serde_json::from_value(result).unwrap_or_default();
            if descriptions.len() == of_dapp.len() {
                for (coins, description) in of_dapp.iter_mut().zip(descriptions) {
                    coins.description = description.as_deref().map(plain);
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

    /// Send the payments of `request`, or with `preview` say what that does.
    async fn send(&self, request: api::SendRequest) -> Result<Value, Failure> {
        let network = self.settings.network;
        let addresses: Vec<String> = request
            .payments
            .iter()
            .map(|payment| payment.address.clone())
            .collect();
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
            request.allow_lustration,
            network,
        )
        .await
        .map_err(|error| refusal(error, request.allow_lustration))?;
        self.finish(
            &mut inner,
            request.account,
            witness,
            request.preview,
            &addresses,
        )
    }

    /// Join the UTXOs of the account of `request`, or with `preview` say what
    /// that does.
    async fn consolidate(&self, request: api::ConsolidateRequest) -> Result<Value, Failure> {
        let mut inner = self.inner.lock().await;
        inner.check_synced()?;
        let witness = build::consolidate(
            inner.account_mut(request.account)?,
            self.signer(request.account),
            &self.client,
            request.fee.map(NativeCurrencyAmount::from),
            request.allow_lustration,
            self.settings.network,
        )
        .await
        .map_err(|error| refusal(error, request.allow_lustration))?;
        self.finish(&mut inner, request.account, witness, request.preview, &[])
    }

    /// Queue the transaction of `witness`, which the account `account` has just
    /// recorded, and give its [`api::Sent`]. With `preview`, give its
    /// [`api::Summary`] instead, and forget it, so that its inputs are free
    /// again. Its first outputs pay `addresses`.
    fn finish(
        &self,
        inner: &mut Inner,
        account: u32,
        witness: PrimitiveWitness,
        preview: bool,
        addresses: &[String],
    ) -> Result<Value, Failure> {
        if !preview {
            return Ok(json!(self.enqueue(inner, witness)?));
        }
        let summary = build::summarize(inner.account(account)?, &witness, addresses);
        inner
            .driver
            .state_mut()
            .release(transaction_id(&witness.kernel));
        Ok(json!(summary))
    }

    /// Connect a dapp to an account: write a token for it, which only the
    /// user can read.
    async fn connect(&self, request: api::ConnectionRequest) -> Result<api::Connected, Failure> {
        let api::ConnectionRequest { dapp, account } = request;
        let is_name = (1..=64).contains(&dapp.len())
            && dapp
                .bytes()
                .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-'));
        if !is_name {
            return Err(Failure::wallet(
                "a dapp's name has 1 to 64 lowercase letters, digits and hyphens",
            ));
        }
        let mut inner = self.inner.lock().await;
        inner.account(account)?;
        if inner.connection_of(&dapp, account).is_ok() {
            return Err(Failure::wallet(format!(
                "the dapp {dapp} is connected to account {account} already"
            )));
        }
        let token_file = self.token_path(&dapp, account);
        let token = cookie::write(&token_file)
            .map_err(|error| Failure::wallet(format!("cannot write the token: {error}")))?;
        inner.driver.state_mut().connections.push(Connection {
            dapp,
            account,
            token_hash: token_hash(&token),
            type_scripts: vec![],
            methods: vec![],
            always_allowed: false,
            help: None,
        });
        self.persist(&inner.driver)?;
        Ok(api::Connected { token_file })
    }

    fn token_path(&self, dapp: &str, account: u32) -> PathBuf {
        let directory = self.settings.state_path.parent();
        api::token_path(directory.unwrap_or(Path::new("")), dapp, account)
    }

    /// End a connection, and drop its transactions that were not submitted.
    async fn disconnect(&self, request: api::ConnectionRequest) -> Result<(), Failure> {
        let api::ConnectionRequest { dapp, account } = request;
        let mut inner = self.inner.lock().await;
        inner.connection_of(&dapp, account)?;
        let state = inner.driver.state_mut();
        state
            .connections
            .retain(|connection| connection.dapp != dapp || connection.account != account);
        let unsent: Vec<_> = inner
            .account(account)?
            .transactions()
            .iter()
            .filter(|transaction| {
                !transaction.submitted && transaction.dapp.as_ref() == Some(&dapp)
            })
            .map(SentTransaction::id)
            .collect();
        for id in unsent {
            inner.drop_unsent(id);
        }

        // The token opens nothing any more, so a file that stays does no harm.
        if let Err(error) = std::fs::remove_file(self.token_path(&dapp, account)) {
            eprintln!("neptune-defi-wallet: cannot delete the token of {dapp}: {error}");
        }
        self.persist(&inner.driver)
    }

    async fn always_allow(&self, request: api::AlwaysAllowRequest) -> Result<(), Failure> {
        let mut inner = self.inner.lock().await;
        inner
            .connection_of(&request.dapp, request.account)?
            .always_allowed = request.allow;
        self.persist(&inner.driver)
    }

    async fn connections(&self) -> Vec<api::ConnectedDapp> {
        let inner = self.inner.lock().await;
        let connections = inner.driver.state().connections.iter();
        connections
            .map(|connection| api::ConnectedDapp {
                dapp: connection.dapp.clone(),
                account: connection.account,
                type_scripts: connection.type_scripts.clone(),
                methods: connection.methods.clone(),
                always_allowed: connection.always_allowed,
                help: connection.help.clone(),
            })
            .collect()
    }

    /// The dapps' transactions that wait for approval, the oldest first.
    async fn pending(&self) -> Vec<api::Pending> {
        let mut pending: Vec<_> = self
            .inner
            .lock()
            .await
            .waiting
            .iter()
            .filter(|(_, waiting)| waiting.witness.is_some())
            .map(|(id, waiting)| api::Pending {
                id: *id,
                mast_hash: waiting.mast_hash,
                dapp: waiting.dapp.clone(),
                account: waiting.account,
                expires: waiting.expires,
                summary: waiting.summary.clone(),
                note: waiting.note.clone(),
            })
            .collect();
        pending.sort_by_key(|pending| pending.expires);
        for api::Pending {
            account, summary, ..
        } in &mut pending
        {
            let outputs = summary.outputs.iter_mut();
            let inputs = summary.foreign_inputs.iter_mut();
            let coins = summary
                .spent
                .iter_mut()
                .chain(&mut summary.returned)
                .chain(outputs.flat_map(|output| &mut output.other_coins))
                .chain(inputs.flat_map(|input| &mut input.other_coins));
            self.describe(*account, coins.collect()).await;
        }
        pending
    }

    /// Queue a dapp's transaction, which the user saw and approves.
    async fn approve(&self, request: api::ApproveRequest) -> Result<api::Sent, Failure> {
        let mut inner = self.inner.lock().await;
        let is_waiting = inner.waiting.get(&request.id).is_some_and(|waiting| {
            waiting.mast_hash == request.mast_hash && waiting.witness.is_some()
        });
        let witness = is_waiting
            .then(|| inner.waiting.remove(&request.id))
            .flatten()
            .and_then(|waiting| waiting.witness)
            .ok_or_else(|| Failure::wallet("no such transaction waits for approval"))?;
        self.enqueue(&mut inner, witness)
    }

    /// Set what the dapp of the connection with token hash `token` says
    /// about itself.
    async fn register(
        &self,
        token: Digest,
        request: api::RegisterRequest,
    ) -> Result<api::Registered, Failure> {
        let mut inner = self.inner.lock().await;
        let Connection { dapp, account, .. } = inner.connection(token)?;
        if request.dapp != dapp {
            return Err(Failure::wallet(format!(
                "the user connected this dapp as {dapp}, not as {}",
                plain(&request.dapp)
            )));
        }
        let methods = methods::checked(request.methods).map_err(Failure::wallet)?;
        for type_script in &request.type_scripts {
            if is_known_type_script(*type_script) {
                return Err(Failure::wallet(
                    "NPT and time locks are the wallet's own, not a dapp's",
                ));
            }
            let taken = inner.driver.state().connections.iter().find(|other| {
                other.account == account
                    && other.dapp != dapp
                    && other.type_scripts.contains(type_script)
            });
            if let Some(other) = taken {
                return Err(Failure::wallet(format!(
                    "the dapp {} registered type script {}",
                    other.dapp,
                    type_script.to_hex()
                )));
            }
        }
        let connection = inner.connection_of(&dapp, account)?;
        connection.type_scripts = request.type_scripts;
        connection.methods = methods;
        connection.help = request.help.as_deref().map(plain);
        self.save_or_report(&inner.driver);
        Ok(api::Registered {
            account,
            network: self.settings.network,
            api_version: api::DAPP_API_VERSION,
        })
    }

    async fn utxos(&self, token: Digest) -> Result<Vec<api::DappUtxo>, Failure> {
        let inner = self.inner.lock().await;
        inner.check_synced()?;
        let connection = inner.connection(token)?;
        let state = inner.account(connection.account)?;
        let spendable = build::spendable_by_dapp(
            state.utxos(),
            &state.reserved(),
            Timestamp::now(),
            &connection.type_scripts.into_iter().collect(),
        );
        Ok(spendable
            .into_iter()
            .map(|utxo| api::DappUtxo {
                id: utxo.id(),
                coins: utxo.utxo.coins().iter().map(Into::into).collect(),
            })
            .collect())
    }

    /// Build a dapp's transaction, which then waits for the witnesses of
    /// its type scripts.
    async fn transact(
        &self,
        token: Digest,
        request: api::TransactRequest,
    ) -> Result<api::Drafted, Failure> {
        let mut inner = self.inner.lock().await;
        inner.check_synced()?;
        let Connection {
            dapp,
            account,
            type_scripts,
            ..
        } = inner.connection(token)?;
        let note = request.note.as_deref().map(plain);
        let (draft, summary) = build::transact(
            inner.account_mut(account)?,
            self.signer(account),
            &self.client,
            dapp.clone(),
            request,
            &type_scripts.into_iter().collect(),
            self.settings.network,
        )
        .await
        .map_err(Failure::wallet)?;
        let kernel = &draft.witness.kernel;
        let id = transaction_id(kernel);
        let drafted = api::Drafted {
            id,
            kernel: kernel.encode().into(),
            salted_inputs: draft.witness.input_utxos.encode().into(),
            salted_outputs: draft.witness.output_utxos.encode().into(),
        };
        let waiting = Waiting {
            dapp,
            account,
            mast_hash: kernel.mast_hash(),
            expires: kernel.timestamp + self.settings.approval_limit,
            draft,
            witness: None,
            summary,
            note,
        };
        inner.waiting.insert(id, waiting);
        Ok(drafted)
    }

    /// Take the witnesses of a dapp's transaction, which then waits for
    /// approval, or is queued if the dapp is always allowed. If they do not
    /// make it valid, it goes on waiting for witnesses.
    async fn complete(&self, token: Digest, request: api::ProveRequest) -> Result<(), Failure> {
        let missing = || Failure::wallet("there is no such transaction that lacks witnesses");
        let witnesses = request
            .witnesses
            .iter()
            .map(|witness| TypeScriptAndWitness::decode(&witness.0).map(|witness| *witness))
            .collect::<Result<_, _>>()
            .map_err(|error| Failure::wallet(format!("not a type script and witness: {error}")))?;

        // The type scripts run without the lock, since they are the
        // dapp's and may take long. Meanwhile the transaction may be
        // cancelled and replaced, or completed by another request, and the
        // dapp may be disconnected.
        let (draft, mast_hash) = {
            let inner = self.inner.lock().await;
            let connection = inner.connection(token)?;
            let waiting = inner.waiting.get(&request.id);
            let waiting = waiting
                .filter(|waiting| waiting.is_of(&connection) && waiting.witness.is_none())
                .ok_or_else(missing)?;
            (waiting.draft.clone(), waiting.mast_hash)
        };
        let witness = draft.complete(witnesses).await.map_err(Failure::wallet)?;

        let mut inner = self.inner.lock().await;
        let connection = inner.connection(token)?;
        let waiting = inner
            .waiting
            .get_mut(&request.id)
            .filter(|waiting| waiting.mast_hash == mast_hash && waiting.witness.is_none())
            .ok_or_else(missing)?;
        if connection.always_allowed {
            inner.waiting.remove(&request.id);
            self.enqueue(&mut inner, witness)?;
        } else {
            waiting.witness = Some(witness);
        }
        Ok(())
    }

    /// The key of the dapp of the connection with token hash `token`.
    async fn dapp_key(
        &self,
        token: Digest,
        request: api::DappKeyRequest,
    ) -> Result<api::DappKey, Failure> {
        let inner = self.inner.lock().await;
        let Connection { dapp, account, .. } = inner.connection(token)?;
        let seed_manager = inner.account(account)?.scanner().seed_manager();
        Ok(api::DappKey {
            key: seed_manager.dapp_key(&dapp, request.index),
        })
    }

    /// The hash-lock secret of the dapp of the connection with token hash
    /// `token`, and the hash function it is for.
    async fn hash_lock_secret(
        &self,
        token: Digest,
        request: api::HashLockRequest,
    ) -> Result<(LockHash, Zeroizing<[u8; 32]>), Failure> {
        let api::HashLockRequest { hash, index } = request;
        let hash = LockHash::from_code(hash)
            .ok_or_else(|| Failure::wallet(format!("there is no hash function {hash}")))?;
        if index >= 1 << 31 {
            return Err(Failure::wallet("the index is not below 2^31"));
        }
        let inner = self.inner.lock().await;
        let Connection { dapp, account, .. } = inner.connection(token)?;
        let seed_manager = inner.account(account)?.scanner().seed_manager();
        let secret = match &self.settings.signer {
            Some(node) => node
                .hash_lock_secret(account, hash, &dapp, index)
                .map_err(Failure::wallet)?,
            None => seed_manager
                .hash_lock_secret(hash, &dapp, index)
                .ok_or_else(|| Failure::wallet("the phrase is not here to derive the secret"))?,
        };
        Ok((hash, secret))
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
    async fn cancel(&self, request: api::IdRequest) -> Result<(), Failure> {
        let mut inner = self.inner.lock().await;
        let Some((_, transaction)) = inner.driver.state().transaction(request.id) else {
            return Err(Failure::wallet("there is no such transaction to cancel"));
        };
        if transaction.submitted {
            return Err(Failure::wallet(
                "the transaction was submitted, so it can no longer be cancelled",
            ));
        }
        inner.drop_unsent(request.id);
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
        self.describe(request.account, received.chain(paid).collect())
            .await;
        Ok(history)
    }

    /// Scan the chain again from the birthday, and keep the transactions.
    async fn rescan(&self) {
        let mut inner = self.inner.lock().await;
        inner.restart();
        self.save_or_report(&inner.driver);
        self.blocks.notify_one();
    }

    /// The result of the method `method` with parameters `params`, for the user's
    /// client.
    async fn call_client(&self, method: &str, params: Value) -> Result<Value, Failure> {
        let Some(approver) = &self.approver else {
            return self.call_user(method, params, true).await;
        };
        match method {
            "defi_passwordNonce" => {
                let NoParams {} = parse(params)?;
                Ok(json!(approver.lock().unwrap().nonce()))
            }
            "defi_withPassword" => {
                let request: api::WithPasswordRequest = parse(params)?;
                let checked = approver.lock().unwrap().check(&request);
                checked.map_err(Failure::wallet)?;
                let params = serde_json::from_str(&request.params)
                    .map_err(|error| Failure::new(Failure::INVALID_PARAMS, error))?;
                self.call_user(&request.method, params, true).await
            }
            _ => self.call_user(method, params, false).await,
        }
    }

    /// As [`Self::call_client`], for the methods other than those that prove the
    /// password. What spends, or lets a dapp spend, is refused unless
    /// `may_spend`, which says that the user typed the password, or that there is
    /// none.
    async fn call_user(
        &self,
        method: &str,
        params: Value,
        may_spend: bool,
    ) -> Result<Value, Failure> {
        let check_password = || match may_spend {
            true => Ok(()),
            false => Err(Failure::new(
                Failure::PASSWORD_NEEDED,
                "this takes the password",
            )),
        };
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
            "defi_receivingAddress" => json!(self.receive(parse(params)?).await?),
            // A preview spends nothing, so it takes no password.
            "defi_send" => {
                let request: api::SendRequest = parse(params)?;
                if !request.preview {
                    check_password()?;
                }
                self.send(request).await?
            }
            "defi_consolidate" => {
                let request: api::ConsolidateRequest = parse(params)?;
                if !request.preview {
                    check_password()?;
                }
                self.consolidate(request).await?
            }
            "defi_cancel" => {
                self.cancel(parse(params)?).await?;
                json!({})
            }
            "defi_history" => json!(self.history(parse(params)?).await?),
            "defi_transaction" => {
                let api::TransactionRequest { account, id } = parse(params)?;
                let mut transaction = self.inner.lock().await.transaction(account, id)?;
                let paid = transaction.payments.iter_mut();
                let other_coins = paid.flat_map(|payment| &mut payment.other_coins);
                self.describe(account, other_coins.collect()).await;
                json!(transaction)
            }
            "defi_dial" => {
                let api::DialRequest { address } = parse(params)?;
                let dialled = self.client.call("network_dial", json!([address])).await;
                dialled
                    .map_err(|error| Failure::wallet(format!("the node cannot dial: {error}")))?;
                json!({})
            }
            "defi_rescan" => {
                let NoParams {} = parse(params)?;
                self.rescan().await;
                json!({})
            }
            "defi_askDapp" => {
                let request: api::AskDappRequest = parse(params)?;
                let (dapp, account) = (&request.dapp, request.account);
                let may_spend_unapproved = {
                    let mut inner = self.inner.lock().await;
                    let connection = inner.connection_of(dapp, account)?;
                    let only_reads = connection
                        .methods
                        .iter()
                        .any(|method| method.only_reads && method.name == request.method);
                    connection.always_allowed && !only_reads
                };
                if may_spend_unapproved {
                    check_password()?;
                }
                self.ask_dapp(dapp, account, &request.method, request.params)
                    .await?
            }
            "defi_connect" => {
                let request: api::ConnectionRequest = parse(params)?;
                let connected = self.connect(request.clone()).await?;
                // A dapp that runs already registers now. One that does not run
                // registers when it starts.
                let api::ConnectionRequest { dapp, account } = request;
                let telling = self.ask_dapp(&dapp, account, "dapp_connected", json!([]));
                let _ = tokio::time::timeout(DAPP_TIMEOUT, telling).await;
                json!(connected)
            }
            "defi_disconnect" => {
                self.disconnect(parse(params)?).await?;
                json!({})
            }
            "defi_alwaysAllow" => {
                let request: api::AlwaysAllowRequest = parse(params)?;
                if request.allow {
                    check_password()?;
                }
                self.always_allow(request).await?;
                json!({})
            }
            "defi_connections" => {
                let NoParams {} = parse(params)?;
                json!(self.connections().await)
            }
            "defi_pending" => {
                let NoParams {} = parse(params)?;
                json!(self.pending().await)
            }
            "defi_screens" => {
                let api::AccountRequest { account } = parse(params)?;
                let connections = self.connections().await.into_iter();
                let dapps = connections.filter(|connection| connection.account == account);
                let dapps = dapps.map(|connection| screens::dapp_screen(&connection));
                json!(screens::wallet_screens()
                    .into_iter()
                    .chain(dapps)
                    .collect::<Vec<_>>())
            }
            "defi_approve" => {
                let request = parse(params)?;
                check_password()?;
                json!(self.approve(request).await?)
            }
            _ => return Err(no_method(method)),
        };
        Ok(result)
    }

    /// The result of the method `method` with parameters `params`, for the
    /// dapp whose token has the hash `token`.
    ///
    /// The dapp may be disconnected at any time, so each method looks its
    /// connection up again whenever it takes the lock.
    async fn call_dapp(
        &self,
        token: Digest,
        method: &str,
        params: Value,
    ) -> Result<Value, Failure> {
        let result = match method {
            "dapp_register" => json!(self.register(token, parse(params)?).await?),
            "dapp_receivingAddress" => {
                let NoParams {} = parse(params)?;
                let account = self.inner.lock().await.connection(token)?.account;
                json!(self.receive(api::AccountRequest { account }).await?)
            }
            "dapp_utxos" => {
                let NoParams {} = parse(params)?;
                json!(self.utxos(token).await?)
            }
            "dapp_transact" => json!(self.transact(token, parse(params)?).await?),
            "dapp_prove" => {
                self.complete(token, parse(params)?).await?;
                json!({})
            }
            "dapp_transaction" => {
                let api::IdRequest { id } = parse(params)?;
                json!(self.inner.lock().await.status_for_dapp(token, id)?)
            }
            "dapp_cancel" => {
                let request: api::IdRequest = parse(params)?;
                self.inner.lock().await.status_for_dapp(token, request.id)?;
                self.cancel(request).await?;
                json!({})
            }
            "dapp_key" => json!(self.dapp_key(token, parse(params)?).await?),
            "dapp_hashLock" => {
                let (hash, secret) = self.hash_lock_secret(token, parse(params)?).await?;
                let image = hash.image(&secret);
                json!(api::HashLockImage { image })
            }
            "dapp_hashLockSecret" => {
                let (_, secret) = self.hash_lock_secret(token, parse(params)?).await?;
                json!(api::HashLockSecret { secret: *secret })
            }
            _ => return Err(no_method(method)),
        };
        Ok(result)
    }

    /// Serve the interface of [`super::api`] on `listener` to the user's clients,
    /// which prove that they know `cookie`. This does not end.
    pub async fn serve(self: Arc<Self>, listener: TcpListener, cookie: Cookie) {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let wallet = self.clone();
                    tokio::spawn(async move { wallet.serve_client(stream, &cookie).await });
                }
                Err(error) => {
                    eprintln!("neptune-defi-wallet: cannot accept a client: {error}");
                    tokio::time::sleep(ACCEPT_RETRY_DELAY).await;
                }
            }
        }
    }

    /// Answer the requests on `stream`, one after another, until the client
    /// disconnects or sends a line that is too long or not text. A request that
    /// has arrived is carried out even if the client disconnects.
    async fn serve_client(&self, mut stream: TcpStream, cookie: &Cookie) {
        if let Err(reason) = client::admit(&mut stream, cookie).await {
            eprintln!("neptune-defi-wallet: refused a client: {reason}");
            return;
        }
        let mut stream = BufReader::new(stream);
        while let Ok(Some(line)) = read_line(&mut stream).await {
            let response = self.respond(&line).await;
            if send(&mut stream, &response).await.is_err() {
                return;
            }
        }
    }

    /// The JSON-RPC response to `request`.
    async fn respond(&self, request: &str) -> Value {
        self.inner.lock().await.drop_expired();
        let (id, result) = match serde_json::from_str(request) {
            Ok(Request { method, params, id }) => (id, self.call_client(&method, params).await),
            Err(error) => (Value::Null, Err(Failure::new(Failure::PARSE_ERROR, error))),
        };
        match result {
            Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
            Err(error) => json!({ "jsonrpc": "2.0", "id": id, "error": error }),
        }
    }
}

impl<C: Transport + Clone + Send + Sync + 'static> Answerer for Wallet<C> {
    const ASKER: Asker = Asker::Dapp;

    fn sessions(&self) -> &std::sync::Mutex<Sessions> {
        &self.sessions
    }

    async fn token(&self, dapp: &str, account: u32) -> Result<Cookie, String> {
        let mut inner = self.inner.lock().await;
        // Only the name of a connection is safe to make a path of.
        let connection = inner.connection_of(dapp, account);
        let hash = connection.map_err(|error| error.to_string())?.token_hash;
        let token = std::fs::read(self.token_path(dapp, account))
            .map_err(|error| format!("cannot read the token: {error}"))?;
        Cookie::try_from(token)
            .ok()
            .filter(|token| token_hash(token) == hash)
            .ok_or_else(|| "the token file does not hold the token of the connection".to_owned())
    }

    async fn call(
        &self,
        token: &Cookie,
        _account: u32,
        method: &str,
        params: Value,
    ) -> Result<Value, Failure> {
        self.inner.lock().await.drop_expired();
        self.call_dapp(token_hash(token), method, params).await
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

    /// The connection whose token has the hash `token`.
    fn connection(&self, token: Digest) -> Result<Connection, Failure> {
        let connections = &self.driver.state().connections;
        connections
            .iter()
            .find(|connection| connection.token_hash == token)
            .cloned()
            .ok_or_else(|| Failure::wallet("the dapp is not connected"))
    }

    /// The connection of the dapp and account that `request` names.
    fn connection_of(&mut self, dapp: &str, account: u32) -> Result<&mut Connection, Failure> {
        let connections = &mut self.driver.state_mut().connections;
        connections
            .iter_mut()
            .find(|connection| connection.dapp == dapp && connection.account == account)
            .ok_or_else(|| {
                Failure::wallet(format!(
                    "no dapp {dapp} is connected to account {account}; \
                     `neptune-defi-wallet-cli connect {dapp} --account {account}` connects it"
                ))
            })
    }

    /// How far the transaction `id` is, for the dapp whose token has the
    /// hash `token`, if the transaction is the dapp's.
    fn status_for_dapp(&self, token: Digest, id: Digest) -> Result<TransactionStatus, Failure> {
        let Connection { dapp, account, .. } = self.connection(token)?;
        let is_its = |transaction: &SentTransaction| {
            transaction.id() == id && transaction.dapp.as_ref() == Some(&dapp)
        };
        if let Some(transaction) = self.account(account)?.transaction(id) {
            if is_its(transaction) {
                return Ok(self.status_of(transaction));
            }
        }
        self.failed
            .iter()
            .find(|(of, transaction, _)| *of == account && is_its(transaction))
            .map(|(.., reason)| TransactionStatus::Failed {
                reason: reason.clone(),
            })
            .ok_or_else(|| Failure::wallet("the dapp has no such transaction"))
    }

    /// Keep `kept` as the proven form of the transaction `id`, if a block has
    /// not decided it.
    fn keep(&mut self, id: Digest, kept: Kept) {
        let mut records = self.driver.state_mut().transactions_mut();
        if let Some(record) = records.find(|record| record.id() == id && record.outcome.is_none()) {
            record.proven = Some(Box::new(kept));
        }
    }

    /// Keep no proven form of the transaction `id`.
    fn keep_none(&mut self, id: Digest) {
        let mut records = self.driver.state_mut().transactions_mut();
        if let Some(record) = records.find(|record| record.id() == id) {
            record.proven = None;
        }
    }

    /// Forget the transaction `id`, which was not submitted, and make its inputs
    /// available again. If it is being proven, the prover stops.
    fn drop_unsent(&mut self, id: Digest) {
        self.driver.state_mut().release(id);
        self.unproven.remove(&id);
        self.waiting.remove(&id);
    }

    /// Drop the dapps' transactions that were not approved in time.
    fn drop_expired(&mut self) {
        let now = Timestamp::now();
        let expired: Vec<_> = self
            .waiting
            .iter()
            .filter(|(_, waiting)| waiting.expires <= now)
            .map(|(id, _)| *id)
            .collect();
        for id in expired {
            self.drop_unsent(id);
        }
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
            .map(|(transaction, status)| shown_transaction(transaction, status))
            .collect();

        Ok(api::History {
            received,
            transactions,
        })
    }

    /// The transaction `id` of the account `account`, with its status.
    fn transaction(&self, account: u32, id: Digest) -> Result<api::Transaction, Failure> {
        if let Some(transaction) = self.account(account)?.transaction(id) {
            return Ok(shown_transaction(transaction, self.status_of(transaction)));
        }
        self.failed
            .iter()
            .find(|(of, transaction, _)| *of == account && transaction.id() == id)
            .map(|(_, transaction, reason)| {
                let reason = reason.clone();
                shown_transaction(transaction, TransactionStatus::Failed { reason })
            })
            .ok_or_else(|| Failure::wallet(format!("account {account} has no such transaction")))
    }

    fn status_of(&self, transaction: &SentTransaction) -> TransactionStatus {
        match transaction.outcome {
            Some((Outcome::Confirmed, block)) => TransactionStatus::Confirmed { block },
            Some((Outcome::Conflicted, block)) => TransactionStatus::Conflicted { block },
            Some((Outcome::Retired, block)) => TransactionStatus::Retired { block },
            None if transaction.submitted => TransactionStatus::Submitted,
            None if self.proving == Some(transaction.id()) => TransactionStatus::Proving,
            None => match self.waiting.get(&transaction.id()) {
                Some(Waiting { witness: None, .. }) => TransactionStatus::Drafted,
                Some(_) => TransactionStatus::WaitingForApproval,
                None => TransactionStatus::Queued,
            },
        }
    }
}

/// `transaction`, whose status is `status`, as a client sees it.
fn shown_transaction(transaction: &SentTransaction, status: TransactionStatus) -> api::Transaction {
    let payments: Vec<_> = transaction
        .payments
        .iter()
        .map(|payment| api::Paid {
            address: payment.address.clone(),
            amount: payment.amount.into(),
            other_coins: by_type_script(&payment.other_coins),
        })
        .collect();
    api::Transaction {
        id: transaction.id(),
        paid: api::paid(&payments),
        to: api::recipients(&payments),
        payments,
        dapp: transaction.dapp.clone(),
        fee: transaction.fee.into(),
        timestamp: transaction.timestamp,
        retirement: transaction.retirement,
        status,
    }
}

/// The refusal of a transaction that could not be built for `error`. Without
/// `allow_lustration` the wallet counted fewer UTXOs, so it says so.
fn refusal(error: build::BuildError, allow_lustration: bool) -> Failure {
    match allow_lustration {
        true => Failure::wallet(error),
        false => Failure::wallet(format!(
            "{error}, counting only the UTXOs that need no lustration"
        )),
    }
}

/// The node's peers, from its method `network_peers`, or `None` if it does not
/// list them.
// ponytail: `network_peers` is called by name, since this branch's `RpcApi`
// predates it. Call `RpcApi::peers` once it has it.
async fn node_peers(client: &impl Transport) -> Option<Vec<api::Peer>> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct NodePeer {
        address: String,
        listen_address: Option<String>,
        inbound: bool,
        version: String,
        tip: NodeTip,
    }
    #[derive(Deserialize)]
    struct NodeTip {
        height: BlockHeight,
    }
    #[derive(Deserialize)]
    struct Peers {
        peers: Vec<NodePeer>,
    }
    let answer = client.call("network_peers", json!([])).await.ok()?;
    let Peers { peers } = serde_json::from_value(answer).ok()?;
    let peers = peers.into_iter().map(|peer| api::Peer {
        address: peer.listen_address.unwrap_or(peer.address),
        height: peer.tip.height.value(),
        inbound: peer.inbound,
        version: peer.version,
    });
    Some(peers.collect())
}

fn no_method(name: &str) -> Failure {
    Failure::new(
        Failure::METHOD_NOT_FOUND,
        format!("there is no method {name} for this caller"),
    )
}

fn no_account(number: u32) -> Failure {
    Failure::wallet(format!("there is no account {number}"))
}

/// The states of `coins` by type script, in the order the type scripts appear.
pub(super) fn by_type_script<'a>(
    coins: impl IntoIterator<Item = &'a Coin>,
) -> Vec<api::OtherCoins> {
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
    let mut first_release: Option<Timestamp> = None;
    let mut with_other_coins = NativeCurrencyAmount::zero();
    let unspent = || state.utxos().iter().filter(|utxo| utxo.spent_in.is_none());
    for utxo in unspent() {
        let sum = if utxo.other_coins().next().is_some() {
            &mut with_other_coins
        } else if reserved.contains(&utxo.absolute_index_set) {
            continue;
        } else if utxo.utxo.can_spend_at(now) {
            &mut available
        } else {
            let release = utxo.utxo.release_date();
            first_release = [first_release, release].into_iter().flatten().min();
            &mut time_locked
        };
        *sum += utxo.utxo.get_native_currency_amount();
    }

    // Each transaction that no block decided spends some of the NPT that was
    // available, and pays some back: up to what it spends, that is change, and
    // beyond it, the account gains.
    let mut spent = NativeCurrencyAmount::zero();
    let mut change = NativeCurrencyAmount::zero();
    let mut incoming = NativeCurrencyAmount::zero();
    let pending = state.transactions().iter().filter(|t| t.outcome.is_none());
    for transaction in pending {
        let inputs: NativeCurrencyAmount = unspent()
            .filter(|utxo| transaction.inputs.contains(&utxo.absolute_index_set))
            .filter(|utxo| utxo.other_coins().next().is_none() && utxo.utxo.can_spend_at(now))
            .map(|utxo| utxo.utxo.get_native_currency_amount())
            .sum();
        let back = transaction.returned;
        spent += inputs;
        if back > inputs {
            change += inputs;
            incoming += NativeCurrencyAmount::from_nau(back.to_nau() - inputs.to_nau());
        } else {
            change += back;
        }
    }
    let before = available + spent;
    let after = available + change;
    api::Balance {
        available: before.min(after).into(),
        unconfirmed: incoming.into(),
        constrained: [
            (
                time_locked,
                format!(
                    "NPT time-locked; the first is released {}",
                    first_release.map_or_else(String::new, crate::wallet::methods::to_the_minute)
                ),
            ),
            (
                with_other_coins,
                "NPT beside other coins; only their dapp spends it".to_owned(),
            ),
        ]
        .into_iter()
        .filter(|(amount, _)| !amount.is_zero())
        .map(|(amount, what)| api::Constrained {
            amount: amount.into(),
            what,
        })
        .collect(),
        other_coins: by_type_script(unspent().flat_map(WalletUtxo::other_coins)),
    }
}

/// The parameters of a method that takes none.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NoParams {}

/// The parameters `params`, an array, an object, or null if there are none.
pub(crate) fn parse<P: DeserializeOwned>(params: Value) -> Result<P, Failure> {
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

    /// While a transaction waits for a block, `available` is the smaller of
    /// what the account could spend before it and what it can spend once it is
    /// confirmed, its change included, and `unconfirmed` is what it pays the
    /// account beyond what it spends of it.
    #[test]
    fn change_is_available_and_only_a_gain_is_unconfirmed() {
        use neptune_consensus::transaction::transaction_kernel::TransactionKernelProxy;
        use neptune_mutator_set::removal_record::chunk_dictionary::ChunkDictionary;
        use neptune_mutator_set::removal_record::RemovalRecord;

        let coins = NativeCurrencyAmount::coins;
        let now = Timestamp::now();
        let with_pending = |returned: u32| {
            let (seed_manager, public_keys) = account();
            let mut state = Accounts::single(Scanner::ml_dsa(seed_manager, public_keys, 3));
            let pay = |n| {
                pay_coins(
                    KeyType::Generation,
                    0,
                    true,
                    vec![Coin::new_native_currency(coins(n))],
                )
            };
            state.apply(&block(1, 0, vec![pay(10), pay(60)], vec![]));
            let state = state.first_mut();
            let sixty = state
                .utxos()
                .iter()
                .find(|utxo| utxo.utxo.get_native_currency_amount() == coins(60));
            let input = RemovalRecord {
                absolute_indices: sixty.unwrap().absolute_index_set,
                target_chunks: ChunkDictionary::default(),
            };
            let kernel = TransactionKernelProxy {
                inputs: vec![input],
                outputs: vec![],
                announcements: vec![],
                fee: coins(1),
                coinbase: None,
                timestamp: now,
                mutator_set_hash: Digest::default(),
                merge_bit: false,
            }
            .into_kernel();
            state.record(&kernel, vec![], None, coins(returned));
            balance(state, now)
        };

        // A payment of 5 from the 60, with a fee of 1, has 54 change.
        let paying = with_pending(54);
        assert_eq!(
            (coins(64), coins(0)),
            (paying.available.0, paying.unconfirmed.0)
        );

        // A withdrawal that spends the 60 and gets 70 back gains 10.
        let withdrawing = with_pending(70);
        assert_eq!(
            (coins(70), coins(10)),
            (withdrawing.available.0, withdrawing.unconfirmed.0)
        );
    }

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
                unconfirmed: zero.into(),
                constrained: vec![api::Constrained {
                    amount: NativeCurrencyAmount::coins(4).into(),
                    what: "NPT beside other coins; only their dapp spends it".to_owned(),
                }],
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
        assert_eq!(Vec::<api::Constrained>::new(), after.constrained);
        assert_eq!(vec![vnpt_coins(&[2])], after.other_coins);
        state.roll_back_to(created.id);
        assert_eq!(before, balance(state, now));
    }
}
