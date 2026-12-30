//! A stand-in for `neptune-defi-wallet` that answers a user's client from
//! made-up accounts, without a node, so that the client can be tried by hand. It
//! runs in the client's process, and speaks the real handshake and takes the real proofs of the password, and
//! `neptune-sofun` is connected to account 0 from the start. What it is asked to
//! do it does at once: a transaction is queued and stays queued.

use std::io;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::Mutex;

use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;
use neptune_primitives::block_height::BlockHeight;
use neptune_primitives::network::Network;
use neptune_primitives::timestamp::Timestamp;
use neptune_rpc_api::model::common::RpcNativeCurrencyAmount;
use neptune_wallet::address::generation_address::GenerationSpendingKey;
use num_traits::CheckedSub;
use num_traits::Zero;
use serde::Deserialize;
use serde_json::json;
use serde_json::Value;
use tasm_lib::prelude::Digest;
use tasm_lib::triton_vm::prelude::bfe;
use tasm_lib::triton_vm::prelude::BFieldElement;
use tokio::io::BufReader;
use tokio::net::TcpListener;

use super::api;
use super::api::TransactionStatus;
use super::approval::Approver;
use super::client;
use super::client::UserClient;
use super::daemon::parse;
use super::daemon::Failure;
use super::daemon::NoParams;
use super::methods::Method;
use super::screens;
use crate::chain::BlockId;
use crate::cookie::Cookie;
use crate::plugin::read_line;
use crate::plugin::send;
use crate::wallet::build::Recipient;

/// The height of the made-up tip.
const HEIGHT: u64 = 31_337;

/// The dapp that is connected at the start.
const SOFUN: &str = "neptune-sofun";

/// A connection to a stand-in for `neptune-defi-wallet` on `network`, which
/// this starts in this process, on a free port of 127.0.0.1. If `password` is
/// given, what spends takes it.
pub async fn start(network: Network, password: Option<String>) -> io::Result<UserClient> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let address = listener.local_addr()?;
    let cookie: Cookie = rand::random();
    let mock = Arc::new(Mock::new(network, password.as_deref()));
    tokio::spawn(serve(listener, cookie, mock));
    UserClient::connect(address, &cookie).await
}

/// Answer the clients on `listener` that prove that they know `cookie`. This
/// prints nothing, since it shares the terminal with the client.
async fn serve(listener: TcpListener, cookie: Cookie, mock: Arc<Mock>) {
    while let Ok((mut stream, _)) = listener.accept().await {
        let mock = mock.clone();
        tokio::spawn(async move {
            if client::admit(&mut stream, &cookie).await.is_err() {
                return;
            }
            let mut stream = BufReader::new(stream);
            while let Ok(Some(line)) = read_line(&mut stream).await {
                if send(&mut stream, &mock.respond(&line)).await.is_err() {
                    return;
                }
            }
        });
    }
}

struct Mock {
    network: Network,
    approver: Option<Mutex<Approver>>,
    state: Mutex<State>,
}

struct State {
    labels: Vec<Option<String>>,

    /// The transactions, each with its account, the oldest first.
    transactions: Vec<(u32, api::Transaction)>,
    pending: Vec<api::Pending>,
    connections: Vec<api::ConnectedDapp>,
    peers: Vec<api::Peer>,

    /// The number from which the next id is made.
    next: u64,
}

#[derive(Deserialize)]
struct Request {
    method: String,
    #[serde(default)]
    params: Value,
    #[serde(default)]
    id: Value,
}

impl Mock {
    fn new(network: Network, password: Option<&str>) -> Self {
        let approver = password.map(|password| Mutex::new(Approver::with_salt([7; 16], password)));
        let now = Timestamp::now();
        let payment = |amount| api::Paid {
            address: address(network, 9),
            amount: npt(amount),
            other_coins: vec![],
        };
        let transaction = |id, amount, status| api::Transaction {
            id: digest(id),
            paid: api::paid(&[payment(amount)]),
            to: api::recipients(&[payment(amount)]),
            payments: vec![payment(amount)],
            dapp: None,
            fee: cents(1),
            timestamp: now - Timestamp::days(id as usize),
            retirement: Some(now + Timestamp::hours(6)),
            status,
        };
        let mut state = State {
            labels: vec![Some("savings".to_owned()), None],
            transactions: vec![
                (
                    0,
                    transaction(
                        3,
                        40,
                        TransactionStatus::Confirmed {
                            block: block(HEIGHT - 50),
                        },
                    ),
                ),
                (
                    0,
                    transaction(
                        2,
                        7,
                        TransactionStatus::Failed {
                            reason: "a conflicting transaction was confirmed".to_owned(),
                        },
                    ),
                ),
                (0, transaction(1, 5, TransactionStatus::Proving)),
            ],
            pending: vec![],
            connections: vec![sofun(0)],
            peers: vec![
                peer("/ip4/51.15.139.238/tcp/9798", HEIGHT, false),
                peer("/ip4/139.162.193.206/tcp/9798", HEIGHT, false),
                peer("/ip4/203.0.113.7/tcp/53412", HEIGHT - 2, true),
            ],
            next: 100,
        };
        let id = state.new_id();
        state.pending.push(pending(
            network,
            id,
            SOFUN,
            0,
            "bid_place",
            &json!({"amount": npt(3)}),
        ));
        Self {
            network,
            approver,
            state: Mutex::new(state),
        }
    }

    fn respond(&self, line: &str) -> Value {
        let (id, result) = match serde_json::from_str(line) {
            Ok(Request { method, params, id }) => (id, self.call(&method, params)),
            Err(error) => (Value::Null, Err(Failure::new(Failure::PARSE_ERROR, error))),
        };
        match result {
            Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
            Err(error) => json!({ "jsonrpc": "2.0", "id": id, "error": error }),
        }
    }

    fn call(&self, method: &str, params: Value) -> Result<Value, Failure> {
        let Some(approver) = &self.approver else {
            return self.call_user(method, params, true);
        };
        match method {
            "defi_passwordNonce" => {
                let NoParams {} = parse(params)?;
                Ok(json!(approver.lock().unwrap().nonce()))
            }
            "defi_withPassword" => {
                let request: api::WithPasswordRequest = parse(params)?;
                let checked = approver.lock().unwrap().check(&request);
                checked.map_err(refused)?;
                let params = serde_json::from_str(&request.params)
                    .map_err(|error| Failure::new(Failure::INVALID_PARAMS, error))?;
                self.call_user(&request.method, params, true)
            }
            _ => self.call_user(method, params, false),
        }
    }

    fn call_user(&self, method: &str, params: Value, may_spend: bool) -> Result<Value, Failure> {
        let check_password = || match may_spend {
            true => Ok(()),
            false => Err(Failure::new(
                Failure::PASSWORD_NEEDED,
                "this takes the password",
            )),
        };
        let network = self.network;
        let now = Timestamp::now();
        let mut state = self.state.lock().unwrap();
        let result = match method {
            "defi_status" => {
                let NoParams {} = parse(params)?;
                let tip_time = now - Timestamp::minutes(4);
                json!(api::Status {
                    ready: api::readiness(
                        true,
                        Some(HEIGHT),
                        Some(&state.peers),
                        Some(tip_time),
                        now
                    ),
                    network,
                    block: Some(block(HEIGHT)),
                    node_height: Some(HEIGHT),
                    tip_time: Some(tip_time),
                    peers: Some(state.peers.clone()),
                    is_synced: true,
                    needs_password: self.approver.is_some(),
                })
            }
            "defi_dial" => {
                let api::DialRequest { address } = parse(params)?;
                if !address.starts_with('/') {
                    return Err(refused(format!(
                        "the node cannot dial: {address} is no multiaddress"
                    )));
                }
                state.peers.push(peer(&address, HEIGHT, false));
                json!({})
            }
            "defi_accounts" => {
                let NoParams {} = parse(params)?;
                let accounts = state.labels.iter().enumerate();
                let accounts = accounts.map(|(account, label)| api::Account {
                    account: account as u32,
                    label: label.clone(),
                    available: npt(256 >> account),
                });
                json!(accounts.collect::<Vec<_>>())
            }
            "defi_createAccount" => {
                let api::CreateAccountRequest { label } = parse(params)?;
                state.labels.push(Some(label));
                json!(api::CreatedAccount {
                    account: state.labels.len() as u32 - 1,
                })
            }
            "defi_labelAccount" => {
                let api::LabelAccountRequest { account, label } = parse(params)?;
                *state.label(account)? = Some(label);
                json!({})
            }
            "defi_balance" => {
                let api::AccountRequest { account } = parse(params)?;
                let available = npt(256 >> account);
                state.label(account)?;
                json!(api::Balance {
                    available,
                    unconfirmed: npt(5),
                    constrained: vec![
                        api::Constrained {
                            amount: npt(12),
                            what: "NPT time-locked; the first is released 2029-03-01 12:00"
                                .to_owned(),
                        },
                        api::Constrained {
                            amount: npt(3),
                            what: "NPT beside other coins; only their dapp spends it".to_owned(),
                        },
                        api::Constrained {
                            amount: npt(4),
                            what: "sofun: vNPT, backed by NPT in vaults; withdraw it to spend \
                                   it as NPT"
                                .to_owned(),
                        },
                        api::Constrained {
                            amount: npt(2),
                            what: "sofun: vNPT offered by bid 0; cancel the bid to get it back"
                                .to_owned(),
                        },
                        // A dapp's text with an escape sequence, a reordering
                        // character and a bell, of which the client shows only
                        // the harmless rest.
                        api::Constrained {
                            amount: npt(1),
                            what: "sofun: a dapp's text, not \u{1b}[31mred\u{1b}[0m, \
                                   not \u{202e}reversed\u{202c}, and silent\u{7}"
                                .to_owned(),
                        },
                    ],
                    // The coins that no dapp describes, since the dapp did not
                    // answer in time.
                    other_coins: vec![vnpt(1, None)],
                })
            }
            "defi_receivingAddress" => {
                let api::AccountRequest { account } = parse(params)?;
                state.label(account)?;
                json!(api::Receive {
                    address: address(network, account.into()),
                })
            }
            "defi_send" => {
                let request: api::SendRequest = parse(params)?;
                if !request.preview {
                    check_password()?;
                }
                state.label(request.account)?;
                if request.payments.is_empty() {
                    return Err(refused("there is nothing to send"));
                }
                // The wallet refuses an address that does not parse, so the
                // mock does too.
                for payment in &request.payments {
                    if let Err(error) = Recipient::parse(&payment.address, network) {
                        return Err(refused(format!("invalid address: {error}")));
                    }
                }
                if request.preview {
                    let paid = request.payments.iter();
                    let paid = paid.map(|payment| (Some(payment.address.clone()), payment.amount));
                    let preview = preview(paid.collect(), request.fee, request.allow_lustration);
                    return Ok(json!(preview));
                }
                let payments = request.payments.into_iter().map(|payment| api::Paid {
                    address: payment.address,
                    amount: payment.amount,
                    other_coins: vec![],
                });
                json!(state.queue(request.account, payments.collect(), request.fee, None))
            }
            "defi_consolidate" => {
                let request: api::ConsolidateRequest = parse(params)?;
                if !request.preview {
                    check_password()?;
                }
                state.label(request.account)?;
                if request.preview {
                    let paid = vec![(None, npt(256))];
                    return Ok(json!(preview(paid, request.fee, request.allow_lustration)));
                }
                json!(state.queue(request.account, vec![], request.fee, None))
            }
            "defi_cancel" => {
                let api::IdRequest { id } = parse(params)?;
                let pending = state.pending.len();
                state.pending.retain(|pending| pending.id != id);
                let transactions = state.transactions.len();
                state.transactions.retain(|(_, transaction)| {
                    transaction.id != id || transaction.status != TransactionStatus::Queued
                });
                if (pending, transactions) == (state.pending.len(), state.transactions.len()) {
                    return Err(refused(
                        "there is no such transaction that was not submitted",
                    ));
                }
                json!({})
            }
            "defi_transaction" => {
                let api::TransactionRequest { account, id } = parse(params)?;
                state.label(account)?;
                let found = state
                    .transactions
                    .iter()
                    .find(|(of, transaction)| *of == account && transaction.id == id);
                let found = found.ok_or_else(|| refused("there is no such transaction"))?;
                json!(found.1)
            }
            "defi_history" => {
                let api::HistoryRequest { account, .. } = parse(params)?;
                state.label(account)?;
                let received = |amount, height, spent_in, release_date| api::Received {
                    amount: npt(amount),
                    other_coins: vec![],
                    block: block(height),
                    spent_in,
                    release_date,
                    is_change: false,
                };
                let transactions = state.transactions.iter().rev();
                let transactions = transactions.filter(|(of, _)| *of == account);
                json!(api::History {
                    received: vec![
                        received(256, HEIGHT - 900, None, None),
                        received(12, HEIGHT - 400, None, Some(now + Timestamp::years(3))),
                        received(50, HEIGHT - 300, Some(block(HEIGHT - 50)), None),
                    ],
                    transactions: transactions
                        .map(|(_, transaction)| transaction.clone())
                        .collect(),
                })
            }
            "defi_rescan" => {
                let NoParams {} = parse(params)?;
                json!({})
            }
            "defi_askDapp" => {
                let request: api::AskDappRequest = parse(params)?;
                let (dapp, account) = (request.dapp.as_str(), request.account);
                let connection = state.connection(dapp, account)?;
                let Some(called) = connection.methods.iter().find(|m| m.name == request.method)
                else {
                    return Err(Failure::new(
                        Failure::METHOD_NOT_FOUND,
                        format!("{dapp} has no method {}", request.method),
                    ));
                };
                if called.only_reads {
                    dapp_reads(&called.name, now)
                } else {
                    if connection.always_allowed {
                        check_password()?;
                    }
                    let id = state.new_id();
                    let asked =
                        pending(network, id, dapp, account, &request.method, &request.params);
                    let id = asked.id;
                    state.pending.push(asked);
                    json!(api::Asked { id })
                }
            }
            "defi_connect" => {
                let api::ConnectionRequest { dapp, account } = parse(params)?;
                state.label(account)?;
                if state.connection(&dapp, account).is_ok() {
                    return Err(refused(format!("{dapp} is connected already")));
                }
                let connected = match dapp.as_str() {
                    SOFUN => sofun(account),
                    _ => api::ConnectedDapp {
                        dapp: dapp.clone(),
                        account,
                        type_scripts: vec![],
                        methods: vec![],
                        always_allowed: false,
                        help: None,
                    },
                };
                state.connections.push(connected);
                json!(api::Connected {
                    token_file: format!("/mock/{dapp}-{account}.token").into(),
                })
            }
            "defi_disconnect" => {
                let api::ConnectionRequest { dapp, account } = parse(params)?;
                state.connection(&dapp, account)?;
                state
                    .connections
                    .retain(|connection| connection.dapp != dapp || connection.account != account);
                state
                    .pending
                    .retain(|pending| pending.dapp != dapp || pending.account != account);
                json!({})
            }
            "defi_alwaysAllow" => {
                let api::AlwaysAllowRequest {
                    dapp,
                    account,
                    allow,
                } = parse(params)?;
                if allow {
                    check_password()?;
                }
                state.connection_mut(&dapp, account)?.always_allowed = allow;
                json!({})
            }
            "defi_connections" => {
                let NoParams {} = parse(params)?;
                json!(state.connections)
            }
            "defi_pending" => {
                let NoParams {} = parse(params)?;
                json!(state.pending)
            }
            "defi_screens" => {
                let api::AccountRequest { account } = parse(params)?;
                let dapps = state.connections.iter();
                let dapps = dapps.filter(|connection| connection.account == account);
                json!(screens::wallet_screens()
                    .into_iter()
                    .chain(dapps.map(screens::dapp_screen))
                    .collect::<Vec<_>>())
            }
            "defi_approve" => {
                let api::ApproveRequest { id, mast_hash } = parse(params)?;
                check_password()?;
                let Some(index) = state.pending.iter().position(|pending| pending.id == id) else {
                    return Err(refused("no transaction with this id waits for approval"));
                };
                if state.pending[index].mast_hash != mast_hash {
                    return Err(refused("the transaction changed since it was shown"));
                }
                let approved = state.pending.remove(index);
                let fee = Some(approved.summary.fee);
                let paid = approved
                    .summary
                    .outputs
                    .iter()
                    .filter(|output| !output.returns);
                let paid = paid.map(|output| api::Paid {
                    address: output.address.clone().unwrap_or_default(),
                    amount: output.amount,
                    other_coins: output.other_coins.clone(),
                });
                let paid = paid.collect();
                json!(state.queue_with_id(approved.account, id, paid, fee, Some(approved.dapp)))
            }
            _ => {
                return Err(Failure::new(
                    Failure::METHOD_NOT_FOUND,
                    format!("there is no method {method} for this caller"),
                ))
            }
        };
        Ok(result)
    }
}

impl State {
    fn new_id(&mut self) -> u64 {
        self.next += 1;
        self.next
    }

    fn label(&mut self, account: u32) -> Result<&mut Option<String>, Failure> {
        self.labels
            .get_mut(account as usize)
            .ok_or_else(|| refused(format!("there is no account {account}")))
    }

    fn connection(&self, dapp: &str, account: u32) -> Result<&api::ConnectedDapp, Failure> {
        self.connections
            .iter()
            .find(|connection| connection.dapp == dapp && connection.account == account)
            .ok_or_else(|| refused(format!("{dapp} is not connected to account {account}")))
    }

    fn connection_mut(
        &mut self,
        dapp: &str,
        account: u32,
    ) -> Result<&mut api::ConnectedDapp, Failure> {
        self.connections
            .iter_mut()
            .find(|connection| connection.dapp == dapp && connection.account == account)
            .ok_or_else(|| refused(format!("{dapp} is not connected to account {account}")))
    }

    /// Queue a new transaction of `account` that pays `payments`.
    fn queue(
        &mut self,
        account: u32,
        payments: Vec<api::Paid>,
        fee: Option<RpcNativeCurrencyAmount>,
        dapp: Option<String>,
    ) -> api::Sent {
        let id = digest(self.new_id());
        self.queue_with_id(account, id, payments, fee, dapp)
    }

    fn queue_with_id(
        &mut self,
        account: u32,
        id: Digest,
        payments: Vec<api::Paid>,
        fee: Option<RpcNativeCurrencyAmount>,
        dapp: Option<String>,
    ) -> api::Sent {
        let now = Timestamp::now();
        let transaction = api::Transaction {
            id,
            paid: api::paid(&payments),
            to: api::recipients(&payments),
            payments,
            dapp,
            fee: fee.unwrap_or(cents(1)),
            timestamp: now,
            retirement: Some(now + Timestamp::hours(6)),
            status: TransactionStatus::Queued,
        };
        let sent = api::Sent {
            id,
            fee: transaction.fee,
            retirement: transaction.retirement,
        };
        self.transactions.push((account, transaction));
        sent
    }
}

/// `neptune-sofun`, connected to `account`.
fn sofun(account: u32) -> api::ConnectedDapp {
    let methods: Vec<Method> = [
        crate::standing_swap_order::sofun::service::methods(),
        crate::vault::service::methods(),
    ]
    .concat();
    api::ConnectedDapp {
        dapp: SOFUN.to_owned(),
        account,
        type_scripts: vec![digest(77)],
        methods,
        always_allowed: false,
        help: Some(crate::vault::service::HELP.to_owned()),
    }
}

/// The result of a dapp's method that only reads, `method`.
pub(crate) fn dapp_reads(method: &str, now: Timestamp) -> Value {
    match method {
        "bid_list" => json!([
            {"bid": 0, "offersVnpt": npt(2), "demandsNpt": npt(3), "markup": "50.00%",
             "exchange": "2 vNPT now for 3 NPT time-locked for three years", "status": "open",
             "fillableUntil": now + Timestamp::days(3), "releaseDate": null},
            {"bid": 1, "offersVnpt": npt(10), "demandsNpt": npt(12), "markup": "20.00%",
             "exchange": "10 vNPT now for 12 NPT time-locked for three years", "status": "filled",
             "fillableUntil": null, "releaseDate": now + Timestamp::years(3)},
        ]),
        "bid_history" => json!([
            {"bid": 2, "offersVnpt": npt(1), "demandsNpt": cents(150), "markup": "50.00%",
             "exchange": "1 vNPT now for 1.5 NPT time-locked for three years", "status": "claimed",
             "fillableUntil": null, "releaseDate": now - Timestamp::days(1)},
        ]),
        "bid_market" => json!([
            {"markup": 20.0, "offered": npt(10), "bids": 1},
            {"markup": 50.0, "offered": npt(12), "bids": 2},
            {"markup": 150.0, "offered": npt(16), "bids": 3},
        ]),
        // ponytail: the same answer whatever the amount typed.
        "bid_preview" => json!({
            "exchange": "3 vNPT now for 3.75 NPT time-locked for three years",
            "markup": "25.00%",
            "deposit": npt(0),
        }),
        "vault_balance" => json!({"available": npt(4), "largestWithdrawal": npt(3)}),
        _ => json!([]),
    }
}

/// A transaction that `dapp` asked for by calling its method `method` with
/// `params`, for `account`, and that waits for approval.
fn pending(
    network: Network,
    id: u64,
    dapp: &str,
    account: u32,
    method: &str,
    params: &Value,
) -> api::Pending {
    let now = Timestamp::now();
    let amount = params
        .get("amount")
        .cloned()
        .and_then(|amount| serde_json::from_value(amount).ok())
        .unwrap_or(npt(1));
    let output = |address, returns, release_date| api::SummaryOutput {
        amount,
        other_coins: vec![],
        address,
        release_date,
        returns,
    };
    api::Pending {
        id: digest(id),
        mast_hash: digest(id + 1_000_000),
        dapp: dapp.to_owned(),
        account,
        expires: now + Timestamp::hours(1),
        summary: api::Summary {
            net_npt: amount,
            fee: cents(2),
            lustrated: vec![],
            spent: vec![vnpt(1, Some("1 vNPT in a vault"))],
            returned: vec![],
            outputs: vec![
                output(
                    Some(address(network, 9)),
                    false,
                    Some(now + Timestamp::years(3)),
                ),
                output(None, true, None),
            ],
            foreign_inputs: vec![],
        },
        note: Some(format!("{method} with {params}")),
    }
}

/// A peer at `address` that claims a tip at `height`.
fn peer(address: &str, height: u64, inbound: bool) -> api::Peer {
    api::Peer {
        address: address.to_owned(),
        height,
        inbound,
        version: "0.21.0".to_owned(),
    }
}

fn refused(message: impl ToString) -> Failure {
    Failure::new(Failure::REFUSED, message)
}

fn digest(n: u64) -> Digest {
    Digest::new([bfe!(n); 5])
}

fn block(height: u64) -> BlockId {
    BlockId {
        height: BlockHeight::from(height),
        hash: digest(height),
    }
}

fn npt(coins: u32) -> RpcNativeCurrencyAmount {
    NativeCurrencyAmount::coins(coins).into()
}

/// What a transaction would do that pays `paid`, an address or else the account
/// itself for each amount, and `fee`, from a UTXO of 256 NPT, the change
/// returning. The UTXO is so old that it is lustrated, if `allow_lustration`;
/// otherwise the mock pretends to have a newer one.
fn preview(
    paid: Vec<(Option<String>, RpcNativeCurrencyAmount)>,
    fee: Option<RpcNativeCurrencyAmount>,
    allow_lustration: bool,
) -> api::Summary {
    let fee = NativeCurrencyAmount::from(fee.unwrap_or(cents(1)));
    let spent = NativeCurrencyAmount::coins(256);
    let mut outputs = vec![];
    let mut rest = spent.checked_sub(&fee).unwrap_or_default();
    let mut net = fee;
    for (address, amount) in paid {
        let amount = NativeCurrencyAmount::from(amount);
        rest = rest.checked_sub(&amount).unwrap_or_default();
        let returns = address.is_none();
        if !returns {
            net += amount;
        }
        outputs.push(api::SummaryOutput {
            amount: amount.into(),
            other_coins: vec![],
            address,
            release_date: None,
            returns,
        });
    }
    if rest > NativeCurrencyAmount::zero() {
        outputs.push(api::SummaryOutput {
            amount: rest.into(),
            other_coins: vec![],
            address: None,
            release_date: None,
            returns: true,
        });
    }
    api::Summary {
        net_npt: net.into(),
        fee: fee.into(),
        lustrated: match allow_lustration {
            true => vec![spent.into()],
            false => vec![],
        },
        spent: vec![],
        returned: vec![],
        outputs,
        foreign_inputs: vec![],
    }
}

/// `hundredths` hundredths of an NPT.
fn cents(hundredths: i128) -> RpcNativeCurrencyAmount {
    NativeCurrencyAmount::from_nau(NativeCurrencyAmount::coins(1).to_nau() / 100 * hundredths)
        .into()
}

/// Other coins of the type script of vNPT, with `count` states.
fn vnpt(count: u64, description: Option<&str>) -> api::OtherCoins {
    api::OtherCoins {
        type_script_hash: digest(77),
        states: (0..count)
            .map(|n| vec![BFieldElement::new(n + 1)].into())
            .collect(),
        description: description.map(str::to_owned),
    }
}

/// A real receiving address on `network`, made from the number `n`.
fn address(network: Network, n: u64) -> String {
    GenerationSpendingKey::derive_from_seed(digest(n))
        .to_address()
        .to_bech32m(network)
        .expect("a receiving address has an encoding")
}
