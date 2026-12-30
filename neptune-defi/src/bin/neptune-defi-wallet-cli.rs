//! `neptune-defi-wallet-cli`, a command-line client of `neptune-defi-wallet`.

use std::collections::VecDeque;
use std::error::Error;
use std::io::stdout;
use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;
use std::time::Instant;

use clap::Parser;
use clap::Subcommand;
use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;
use neptune_defi::wallet::api;
use neptune_defi::wallet::api::TransactionStatus;
use neptune_defi::wallet::client::UserClient;
use neptune_defi::wallet::daemon::Failure;
use neptune_defi::wallet::keys::ask;
use neptune_defi::wallet::methods;
use neptune_defi::wallet::methods::MethodResult;
use neptune_defi::wallet::screens::Screen;
use neptune_defi::wallet::session::CallError;
use neptune_defi::wallet::ui;
use neptune_defi::wallet::ui::clipboard::Clipboard;
use neptune_defi::wallet::ui::date;
use neptune_defi::wallet::ui::npt;
use neptune_defi::wallet::ui::others;
use neptune_defi::wallet::ui::App;
use neptune_defi::wallet::ui::Effect;
use neptune_primitives::data_directory::DataDirectory;
use neptune_primitives::network::Network;
use neptune_rpc_api::model::common::RpcNativeCurrencyAmount;
use ratatui::buffer::Buffer;
use ratatui::crossterm::event;
use ratatui::crossterm::event::DisableBracketedPaste;
use ratatui::crossterm::event::DisableMouseCapture;
use ratatui::crossterm::event::EnableBracketedPaste;
use ratatui::crossterm::event::EnableMouseCapture;
use ratatui::crossterm::execute;
use ratatui::layout::Rect;
use ratatui::DefaultTerminal;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::json;
use serde_json::Value;
use tasm_lib::prelude::Digest;
use zeroize::Zeroizing;

/// A client of neptune-defi-wallet, which must be running.
#[derive(Debug, Parser)]
struct Args {
    /// The network, as given to neptune-defi-wallet.
    #[clap(long, short, default_value = "main")]
    network: Network,

    /// neptune-core's data directory, as given to neptune-defi-wallet.
    #[clap(long, value_name = "DIR")]
    data_dir: Option<PathBuf>,

    /// The port on 127.0.0.1 where neptune-defi-wallet serves its JSON-RPC
    /// interface.
    #[clap(long, default_value_t = api::DEFAULT_PORT)]
    port: u16,

    /// Answer from made-up accounts in this process, without
    /// neptune-defi-wallet or a node, to try the client by hand.
    #[cfg(feature = "mock")]
    #[clap(long)]
    mock: bool,

    /// With --mock, make what spends take this password.
    #[cfg(feature = "mock")]
    #[clap(long, requires = "mock", value_name = "PASSWORD")]
    mock_password: Option<String>,

    /// The account that the command is about.
    #[clap(long, default_value = "0", global = true)]
    account: u32,

    #[clap(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Show whether the wallet has caught up with the chain.
    Status,

    /// Connect the node to a peer, at a multiaddress such as
    /// /ip4/1.2.3.4/tcp/9798.
    Dial { address: String },

    /// Show the accounts.
    Accounts,

    /// Create the next account. Only a 24-word phrase has more than one, and the
    /// last one must have received something.
    CreateAccount { label: String },

    /// Name the account given with --account.
    LabelAccount { label: String },

    /// Show the balance.
    Balance,

    /// Show an address to receive a payment.
    Receive,

    /// Send NPT, in one transaction, to each address the amount after it. The
    /// wallet proves the transaction, which takes minutes, and then submits it;
    /// `history` shows how far it is.
    Send {
        /// Addresses, each followed by the amount it gets, in NPT.
        #[clap(value_names = ["ADDRESS", "AMOUNT"], required = true, num_args = 2..)]
        payments: Vec<String>,

        /// The fee, in NPT, instead of the default one.
        #[clap(long, value_parser = api::parse_amount)]
        fee: Option<NativeCurrencyAmount>,

        /// Send without showing what the transaction does and asking first.
        #[clap(long)]
        yes: bool,

        /// Spend no UTXO that the transaction would have to lustrate, which
        /// makes its amount public.
        #[clap(long)]
        no_lustration: bool,
    },

    /// Merge the smallest UTXOs into one, so that one transaction can pay more.
    Consolidate {
        /// The fee, in NPT, instead of the default one.
        #[clap(long, value_parser = api::parse_amount)]
        fee: Option<NativeCurrencyAmount>,

        /// Consolidate without showing what the transaction does and asking
        /// first.
        #[clap(long)]
        yes: bool,

        /// Join no UTXO that the transaction would have to lustrate.
        #[clap(long)]
        no_lustration: bool,
    },

    /// Cancel a transaction that was not submitted yet.
    Cancel {
        #[clap(value_parser = parse_id)]
        id: Digest,
    },

    /// Show one transaction and how far it is.
    Transaction {
        #[clap(value_parser = parse_id)]
        id: Digest,
    },

    /// Show the UTXOs received and the transactions, newest first.
    History {
        /// Which page to show.
        #[clap(default_value = "0")]
        page: usize,
    },

    /// Scan the chain again.
    Rescan,

    /// Let a dapp use the account given with --account, and show the file
    /// with the token it needs. Its transactions wait for approval.
    Connect { dapp: String },

    /// End a dapp's connection to the account given with --account.
    Disconnect { dapp: String },

    /// Let a dapp spend all the NPT of the account given with --account
    /// without approval.
    AlwaysAllow {
        dapp: String,

        /// Ask for approval again.
        #[clap(long)]
        off: bool,
    },

    /// Show the dapps connected.
    Connections,

    /// Show what a dapp connected to the account given with --account can do, or
    /// have it do that. Both programs must be running.
    Dapp {
        dapp: String,

        /// Go on without showing what the command would do and asking first,
        /// for a command that the dapp can preview.
        #[clap(long)]
        yes: bool,

        /// The dapp's command, and what it takes. Without it, the commands are
        /// shown.
        #[clap(value_name = "COMMAND")]
        typed: Vec<String>,
    },

    /// Show the dapps' transactions that wait for approval.
    Pending,

    /// Show a dapp's transaction, and approve it. `cancel` rejects it.
    Approve {
        #[clap(value_parser = parse_id)]
        id: Digest,
    },
    /// Show the wallet's screens in the terminal, to use with the keyboard or the
    /// mouse.
    Ui,
}

fn parse_id(typed: &str) -> Result<Digest, String> {
    Digest::try_from_hex(typed).map_err(|error| error.to_string())
}

#[tokio::main]
async fn main() -> ExitCode {
    match run(Args::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

struct Client(UserClient);

impl Client {
    /// The password, which the user types, if `neptune-defi-wallet` has one.
    async fn password(&self) -> Result<Option<Zeroizing<String>>, Box<dyn Error>> {
        let status: api::Status = self.call("defi_status", json!([])).await?;
        let typed = status.needs_password.then(|| ask("Password: "));
        Ok(typed.transpose()?)
    }

    async fn call<R: DeserializeOwned>(
        &self,
        method: &str,
        params: impl Serialize,
    ) -> Result<R, Box<dyn Error>> {
        self.call_with(None, method, params).await
    }

    /// Call `method`, and prove that the user typed `password`, if there is one.
    async fn call_with<R: DeserializeOwned>(
        &self,
        password: Option<Zeroizing<String>>,
        method: &str,
        params: impl Serialize,
    ) -> Result<R, Box<dyn Error>> {
        let result = match password {
            Some(password) => self.0.call_with_password(&password, method, params).await,
            None => self.0.call(method, params).await,
        };
        result.map_err(message)
    }

    /// Have a dapp do what `request` says. The user types the password if
    /// `neptune-defi-wallet` asks for it.
    async fn ask_dapp(&self, request: &api::AskDappRequest) -> Result<Value, Box<dyn Error>> {
        match self.0.call("defi_askDapp", request).await {
            Err(CallError::Refused(failure)) if failure.code() == Failure::PASSWORD_NEEDED => {
                let password = self.password().await?;
                self.call_with(password, "defi_askDapp", request).await
            }
            result => result.map_err(message),
        }
    }

    /// Show what `method` would do with `request`, which asks for a preview,
    /// and go on only if the user says so.
    async fn confirm(&self, method: &str, request: impl Serialize) -> Result<(), Box<dyn Error>> {
        let summary: api::Summary = self.call(method, request).await?;
        for line in ui::summary_lines(&summary) {
            println!("{}", linked(&line));
        }
        println!("Send? [y/N]");
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        if answer.trim() != "y" {
            return Err("not sent".into());
        }
        Ok(())
    }

    /// Show `pending`, and approve it if the user says so.
    async fn approve(&self, pending: api::Pending) -> Result<(), Box<dyn Error>> {
        print_pending(&pending);
        let password = self.password().await?;
        if password.is_none() {
            println!("Approve? [y/N]");
            let mut answer = String::new();
            std::io::stdin().read_line(&mut answer)?;
            if answer.trim() != "y" {
                return Err("not approved; `cancel` rejects the transaction".into());
            }
        }
        let request = api::ApproveRequest {
            id: pending.id,
            mast_hash: pending.mast_hash,
        };
        print_sent(self.call_with(password, "defi_approve", request).await?);
        Ok(())
    }

    /// The dapp's transaction `id`, if it waits for approval.
    async fn pending(&self, id: Digest) -> Result<Option<api::Pending>, Box<dyn Error>> {
        let pending: Vec<api::Pending> = self.call("defi_pending", json!([])).await?;
        Ok(pending.into_iter().find(|pending| pending.id == id))
    }

    /// Show the commands of the dapp `dapp`, or run the one that the user typed.
    async fn run_dapp(
        &self,
        dapp: String,
        account: u32,
        typed: &[String],
        network: Network,
        yes: bool,
    ) -> Result<(), Box<dyn Error>> {
        let connections: Vec<api::ConnectedDapp> = self.call("defi_connections", json!([])).await?;
        let methods = connections
            .into_iter()
            .find(|connection| connection.dapp == dapp && connection.account == account)
            .ok_or_else(|| {
                format!("{dapp} is not connected to account {account}; `connect {dapp}` does that")
            })?
            .methods;
        if methods.is_empty() {
            return Err(
                format!("{dapp} has said nothing about its commands; is it running?").into(),
            );
        }
        let Some((name, typed)) = typed.split_first() else {
            let previews: Vec<_> = methods
                .iter()
                .filter_map(|method| method.preview.clone())
                .collect();
            for method in methods
                .iter()
                .filter(|method| !previews.contains(&method.name))
            {
                println!("{}", method.usage());
                println!("    {}", method.help);
            }
            return Ok(());
        };
        let find = |name: &str| methods.iter().find(|method| method.name == name).cloned();
        let method = find(name)
            .ok_or_else(|| format!("{dapp} has no command {name}; `dapp {dapp}` shows them"))?;
        let params = method.read_in_order(typed, network)?;
        let preview = method.preview.as_deref().and_then(find);
        if let (Some(preview), false) = (preview, yes) {
            let request = api::AskDappRequest {
                params: params.clone(),
                dapp: dapp.clone(),
                account,
                method: preview.name,
            };
            let result = self.ask_dapp(&request).await?;
            if let MethodResult::Record(fields) = preview.result {
                print!("{}", methods::show_record(&fields, &result)?);
            }
            println!("Go on? [y/N]");
            let mut answer = String::new();
            std::io::stdin().read_line(&mut answer)?;
            if answer.trim() != "y" {
                return Err("not done".into());
            }
        }
        let request = api::AskDappRequest {
            params,
            dapp,
            account,
            method: method.name,
        };
        let result = self.ask_dapp(&request).await?;
        match method.result {
            MethodResult::Rows(fields) => print!("{}", methods::show(&fields, &result)?),
            MethodResult::Curve(fields) => {
                for row in methods::chart(&fields, &result, 72, 8)? {
                    println!("{row}");
                }
                print!("\n{}", methods::show(&fields, &result)?)
            }
            MethodResult::Record(fields) => print!("{}", methods::show_record(&fields, &result)?),
            MethodResult::Transaction => {
                let api::Asked { id } = serde_json::from_value(result)?;
                match self.pending(id).await? {
                    Some(pending) => self.approve(pending).await?,
                    None => {
                        println!("id:      {}", id.to_hex());
                        println!("It needs no approval; `transaction <id>` tracks it.");
                    }
                }
            }
        }
        Ok(())
    }
}

fn message(error: CallError) -> Box<dyn Error> {
    match error {
        CallError::Refused(failure) => failure.to_string(),
        error @ CallError::Unanswered(_) => error.to_string(),
    }
    .into()
}

/// The connection to `neptune-defi-wallet`, or with --mock to a stand-in.
async fn open(args: &Args) -> Result<UserClient, Box<dyn Error>> {
    #[cfg(feature = "mock")]
    if args.mock {
        let password = args.mock_password.clone();
        return Ok(neptune_defi::wallet::mock::start(args.network, password).await?);
    }
    let data_directory = DataDirectory::get(args.data_dir.clone(), args.network)?;
    Ok(UserClient::open(&data_directory, args.port).await?)
}

async fn run(args: Args) -> Result<(), Box<dyn Error>> {
    let client = Client(open(&args).await?);
    let fee = |fee: Option<NativeCurrencyAmount>| fee.map(RpcNativeCurrencyAmount::from);
    let account = args.account;

    match args.command {
        Command::Status => {
            let status: api::Status = client.call("defi_status", json!([])).await?;
            let height = |height: Option<u64>| height.map_or("none".to_owned(), |h| h.to_string());
            let yes = |is: bool| if is { "yes" } else { "no" };
            println!(
                "ready:       {}",
                json!(status.ready).as_str().unwrap_or_default()
            );
            println!("network:     {}", status.network);
            println!(
                "wallet at:   {}",
                height(status.block.map(|block| block.height.value()))
            );
            println!("node at:     {}", height(status.node_height));
            println!("tip made:    {}", date(status.tip_time));
            println!("caught up:   {}", yes(status.is_synced));
            match status.peers {
                None => println!("peers:       not listed by the node"),
                Some(peers) => {
                    println!("peers:       {}", peers.len());
                    for peer in peers {
                        let direction = if peer.inbound { "in " } else { "out" };
                        println!(
                            "  {direction} at {:>8}  {}  {}",
                            peer.height,
                            peer.version,
                            methods::plain(&peer.address)
                        );
                    }
                }
            }
        }
        Command::Dial { address } => {
            let _: Value = client
                .call("defi_dial", api::DialRequest { address })
                .await?;
            println!("The node dials it; `status` shows whether it connected.");
        }
        Command::Accounts => {
            let accounts: Vec<api::Account> = client.call("defi_accounts", json!([])).await?;
            for api::Account {
                account,
                label,
                available,
            } in accounts
            {
                let label = label.map_or_else(String::new, |label| format!(" ({label})"));
                println!("{account}{label}: {}", npt(available));
            }
        }
        Command::CreateAccount { label } => {
            let request = api::CreateAccountRequest { label };
            let created: api::CreatedAccount = client.call("defi_createAccount", request).await?;
            println!("created account {}", created.account);
        }
        Command::LabelAccount { label } => {
            let request = api::LabelAccountRequest { account, label };
            let _: serde_json::Value = client.call("defi_labelAccount", request).await?;
            println!("named account {account}");
        }
        Command::Balance => {
            let request = api::AccountRequest { account };
            let balance: api::Balance = client.call("defi_balance", request).await?;
            println!("available:   {}", npt(balance.available));
            println!("unconfirmed: {}", npt(balance.unconfirmed));
            if !balance.constrained.is_empty() {
                println!("Constrained:");
            }
            for constrained in balance.constrained {
                let what = methods::plain(&constrained.what);
                let amount = api::rounded(constrained.amount.0);
                println!("  {amount} {what}");
            }
            if !balance.other_coins.is_empty() {
                println!("Other coins, which no connected dapp describes:");
            }
            for coins in balance.other_coins {
                if let Some(description) = coins.description {
                    println!("  {}", methods::plain(&description));
                    continue;
                }
                println!("  type script {}", coins.type_script_hash.to_hex());
                for state in coins.states {
                    println!("    state {state}");
                }
            }
        }
        Command::Receive => {
            let receive: api::Receive = client
                .call("defi_receivingAddress", api::AccountRequest { account })
                .await?;
            println!("{}", receive.address);
        }
        Command::Send {
            payments,
            fee: typed_fee,
            yes,
            no_lustration,
        } => {
            let mut request = api::SendRequest {
                payments: payments_of(&payments)?,
                fee: fee(typed_fee),
                account,
                preview: true,
                allow_lustration: !no_lustration,
            };
            if !yes {
                client.confirm("defi_send", &request).await?;
            }
            request.preview = false;
            let password = client.password().await?;
            print_sent(client.call_with(password, "defi_send", request).await?);
        }
        Command::Consolidate {
            fee: typed_fee,
            yes,
            no_lustration,
        } => {
            let mut request = api::ConsolidateRequest {
                fee: fee(typed_fee),
                account,
                preview: true,
                allow_lustration: !no_lustration,
            };
            if !yes {
                client.confirm("defi_consolidate", &request).await?;
            }
            request.preview = false;
            let password = client.password().await?;
            print_sent(
                client
                    .call_with(password, "defi_consolidate", request)
                    .await?,
            );
        }
        Command::Cancel { id } => {
            let _: serde_json::Value = client.call("defi_cancel", api::IdRequest { id }).await?;
            println!("cancelled");
        }
        Command::Transaction { id } => {
            let request = api::TransactionRequest { id, account };
            print_transaction(client.call("defi_transaction", request).await?);
        }
        Command::History { page } => {
            let request = api::HistoryRequest { page, account };
            print_history(client.call("defi_history", request).await?);
        }
        Command::Rescan => {
            let _: serde_json::Value = client.call("defi_rescan", json!([])).await?;
            println!("scanning the chain again; `status` shows how far the wallet is");
        }
        Command::Connect { dapp } => {
            let request = api::ConnectionRequest { dapp, account };
            let connected: api::Connected = client.call("defi_connect", request).await?;
            println!("{}", connected.token_file.display());
        }
        Command::Disconnect { dapp } => {
            let request = api::ConnectionRequest { dapp, account };
            let _: serde_json::Value = client.call("defi_disconnect", request).await?;
            println!("disconnected");
        }
        Command::AlwaysAllow { dapp, off } => {
            let password = if off { None } else { client.password().await? };
            let request = api::AlwaysAllowRequest {
                dapp,
                account,
                allow: !off,
            };
            let _: serde_json::Value = client
                .call_with(password, "defi_alwaysAllow", request)
                .await?;
            println!(
                "its transactions {}",
                if off {
                    "wait for approval"
                } else {
                    "need no approval"
                }
            );
        }
        Command::Connections => {
            let connections: Vec<api::ConnectedDapp> =
                client.call("defi_connections", json!([])).await?;
            for connection in connections {
                let note = if connection.always_allowed {
                    ", always allowed: its transactions are sent without approval"
                } else {
                    ""
                };
                println!(
                    "{} in account {}{note}",
                    connection.dapp, connection.account
                );
            }
        }
        Command::Dapp { dapp, yes, typed } => {
            client
                .run_dapp(dapp, account, &typed, args.network, yes)
                .await?;
        }
        Command::Pending => {
            let pending: Vec<api::Pending> = client.call("defi_pending", json!([])).await?;
            for pending in pending {
                print_pending(&pending);
            }
        }
        Command::Approve { id } => {
            let pending = client.pending(id).await?;
            let pending = pending.ok_or("no such transaction waits for approval")?;
            client.approve(pending).await?;
        }
        Command::Ui => run_ui(client.0, args.network, account).await?,
    }
    Ok(())
}

/// The payments typed as `typed`: addresses, each followed by its amount.
fn payments_of(typed: &[String]) -> Result<Vec<api::Payment>, Box<dyn Error>> {
    if !typed.len().is_multiple_of(2) {
        return Err("each address needs an amount after it".into());
    }
    typed
        .chunks(2)
        .map(|pair| {
            let amount =
                api::parse_amount(&pair[1]).map_err(|error| format!("{}: {error}", pair[1]))?;
            Ok(api::Payment {
                address: pair[0].clone(),
                amount: amount.into(),
            })
        })
        .collect()
}

fn print_sent(sent: api::Sent) {
    println!("id:      {}", sent.id.to_hex());
    println!("fee:     {}", npt(sent.fee));
    println!("retires: {}", date(sent.retirement));
    println!("queued for proving; `transaction <id>` tracks it");
    println!("if no block includes it before it retires, its inputs are free again");
}

/// What a dapp's transaction does. Only the last line and the descriptions of
/// coins are the dapp's words.
fn print_pending(pending: &api::Pending) {
    for line in ui::pending_lines(pending) {
        println!("{}", linked(&line));
    }
}

/// `line` with lustration a link to its documentation, if it goes to a
/// terminal.
fn linked(line: &str) -> String {
    match std::io::stdout().is_terminal() {
        true => ui::link_lustration_text(line),
        false => line.to_owned(),
    }
}

fn print_history(history: api::History) {
    println!("Received:");
    for received in history.received {
        let mut notes = String::new();
        notes += &others(&received.other_coins);
        if received.is_change {
            notes += ", change";
        }
        if let Some(release_date) = received.release_date {
            notes += &format!(", locked until {}", release_date.standard_format());
        }
        if let Some(block) = received.spent_in {
            notes += &format!(", spent in block {}", block.height);
        }
        println!(
            "  block {}: {}{notes}",
            received.block.height,
            npt(received.amount)
        );
    }

    println!("Transactions:");
    for transaction in history.transactions {
        print_transaction(transaction);
    }
}

/// Print `transaction`, its status first.
fn print_transaction(transaction: api::Transaction) {
    {
        let status = match transaction.status {
            TransactionStatus::Drafted => "waiting for its dapp".to_owned(),
            TransactionStatus::WaitingForApproval => "waiting for approval".to_owned(),
            TransactionStatus::Queued => "queued".to_owned(),
            TransactionStatus::Proving => "proving".to_owned(),
            TransactionStatus::Submitted => {
                format!("submitted, retires {}", date(transaction.retirement))
            }
            TransactionStatus::Confirmed { block } => {
                format!("confirmed in block {}", block.height)
            }
            TransactionStatus::Conflicted { block } => {
                format!("not confirmed: block {} spent its inputs", block.height)
            }
            TransactionStatus::Retired { block } => {
                format!("not confirmed: retired at block {}", block.height)
            }
            TransactionStatus::Failed { reason } => format!("not sent: {reason}"),
        };
        println!("  {}", transaction.id.to_hex());
        println!("    built:  {}", transaction.timestamp.standard_format());
        println!("    status: {status}");
        println!("    fee:    {}", npt(transaction.fee));
        match transaction.dapp {
            Some(dapp) => println!("    by:     {dapp}"),
            None if transaction.payments.is_empty() => println!("    consolidation"),
            None => {}
        }
        for payment in transaction.payments {
            println!(
                "    pays:   {}{} to {}",
                npt(payment.amount),
                others(&payment.other_coins),
                payment.address
            );
        }
    }
}

/// Show the wallet's screens in the terminal until the user quits.
async fn run_ui(client: UserClient, network: Network, account: u32) -> Result<(), Box<dyn Error>> {
    let screens: Vec<Screen> = client
        .call("defi_screens", json!({ "account": account }))
        .await
        .map_err(message)?;
    let title = format!(" neptune-defi-wallet - {network} - account {account}");
    let mut terminal = ratatui::init();
    // A terminal without an alternate screen, such as GNU screen by default,
    // still shows what was there before, which the first frame would not
    // overwrite.
    terminal.clear()?;
    execute!(stdout(), EnableMouseCapture, EnableBracketedPaste)?;
    // `ratatui::init` restores the terminal after a panic, but for the mouse.
    let restore = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = execute!(stdout(), DisableMouseCapture, DisableBracketedPaste);
        restore(info);
    }));

    let size = terminal.size()?;
    let area = Rect::new(0, 0, size.width, size.height);
    let app = App::new(title, network, account, screens, area);
    let result = ui_loop(&mut terminal, &client, app).await;
    let _ = execute!(stdout(), DisableMouseCapture, DisableBracketedPaste);
    ratatui::restore();
    result
}

/// Draw `app`, carry out its effects, and hand it the terminal's events, until
/// the user quits.
/// How long `ui` waits for an answer before it draws the screen without it.
const QUICK_ANSWER: Duration = Duration::from_millis(100);

async fn ui_loop(
    terminal: &mut DefaultTerminal,
    client: &UserClient,
    mut app: App,
) -> Result<(), Box<dyn Error>> {
    let mut clipboard = Clipboard::new();
    // The last frame drawn, from which a selection is copied.
    let mut last_frame = Buffer::empty(Rect::default());
    let mut effects = VecDeque::from(app.start());
    loop {
        match effects.pop_front() {
            Some(Effect::Quit) => return Ok(()),
            Some(Effect::Copy(text)) => {
                let done = clipboard.copy(&text, &mut stdout());
                app.set_status(done);
            }
            Some(Effect::CopySelection) => {
                let text = ui::selected_text(&app, &last_frame);
                let done = clipboard.copy(&text, &mut stdout());
                app.set_status(done);
            }
            Some(Effect::Call(request)) => {
                // A screen that opens has no values until the answer comes. Drawn
                // before a quick answer, it would flash empty, so it is drawn only
                // if the answer takes longer.
                let answer = {
                    let (method, params) = (&request.method, &request.params);
                    let call = async {
                        match &request.password {
                            Some(password) => {
                                client.call_with_password(password, method, params).await
                            }
                            None => client.call(method, params).await,
                        }
                    };
                    let mut call = std::pin::pin!(call);
                    match tokio::time::timeout(QUICK_ANSWER, &mut call).await {
                        Ok(answer) => answer,
                        Err(_) => {
                            last_frame = terminal
                                .draw(|frame| {
                                    ui::draw(&app, frame);
                                    ui::link_lustration(frame.buffer_mut());
                                })?
                                .buffer
                                .clone();
                            call.await
                        }
                    }
                };
                effects.extend(app.answered(*request, answer));
            }
            None => {
                last_frame = terminal
                    .draw(|frame| {
                        ui::draw(&app, frame);
                        ui::link_lustration(frame.buffer_mut());
                    })?
                    .buffer
                    .clone();
                let event = tokio::task::block_in_place(event::read)?;
                effects.extend(app.handle(event, Instant::now()));
            }
        }
    }
}
