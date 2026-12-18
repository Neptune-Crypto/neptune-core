//! `neptune-defi-wallet-cli`, a command-line client of `neptune-defi-wallet`.

use std::error::Error;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use clap::Subcommand;
use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;
use neptune_defi::plugin::cookie_hex;
use neptune_defi::wallet::api;
use neptune_defi::wallet::api::TransactionStatus;
use neptune_primitives::data_directory::DataDirectory;
use neptune_primitives::network::Network;
use neptune_primitives::timestamp::Timestamp;
use neptune_rpc_api::api::client::transport::Transport;
use neptune_rpc_api::model::common::RpcNativeCurrencyAmount;
use neptune_rpc_api::model::json::JsonError;
use neptune_rpc_client::http::HttpClient;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::json;
use tasm_lib::prelude::Digest;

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

    /// Send NPT. The wallet proves the transaction, which takes minutes, and
    /// then submits it; `history` shows how far it is.
    Send {
        address: String,

        /// The amount, in NPT.
        #[clap(value_parser = parse_amount)]
        amount: NativeCurrencyAmount,

        /// The fee, in NPT, instead of the default one.
        #[clap(long, value_parser = parse_amount)]
        fee: Option<NativeCurrencyAmount>,
    },

    /// Merge the smallest UTXOs into one, so that one transaction can pay more.
    Consolidate {
        /// The fee, in NPT, instead of the default one.
        #[clap(long, value_parser = parse_amount)]
        fee: Option<NativeCurrencyAmount>,
    },

    /// Cancel a transaction that was not submitted yet.
    Cancel {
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
}

fn parse_amount(typed: &str) -> Result<NativeCurrencyAmount, String> {
    if !typed.contains(|character: char| character.is_ascii_digit()) {
        return Err("not an amount".to_owned());
    }
    NativeCurrencyAmount::coins_from_str(typed).map_err(|error| error.to_string())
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

struct Client(HttpClient);

impl Client {
    async fn call<R: DeserializeOwned>(
        &self,
        method: &str,
        params: impl Serialize,
    ) -> Result<R, Box<dyn Error>> {
        let result = self.0.call(method, serde_json::to_value(params)?).await;
        let value = result.map_err(|error| match error {
            JsonError::Custom { message, .. } => message,
            JsonError::ConnectionFailed { message } => {
                format!("cannot reach neptune-defi-wallet; is it running? {message}")
            }
            error => error.to_string(),
        })?;
        Ok(serde_json::from_value(value)?)
    }
}

async fn run(args: Args) -> Result<(), Box<dyn Error>> {
    let data_directory = DataDirectory::get(args.data_dir, args.network)?;
    let cookie_path = api::cookie_path(&data_directory);
    let cookie = std::fs::read(&cookie_path).map_err(|error| {
        format!(
            "cannot read neptune-defi-wallet's cookie in {}; is it running? {error}",
            cookie_path.display()
        )
    })?;
    let client = Client(HttpClient::with_bearer_token(
        format!("http://127.0.0.1:{}", args.port),
        &cookie_hex(&cookie),
    ));
    let fee = |fee: Option<NativeCurrencyAmount>| fee.map(RpcNativeCurrencyAmount::from);
    let account = args.account;

    match args.command {
        Command::Status => {
            let status: api::Status = client.call("defi_status", json!([])).await?;
            let height = |height: Option<u64>| height.map_or("none".to_owned(), |h| h.to_string());
            println!("network:     {}", status.network);
            println!(
                "wallet at:   {}",
                height(status.block.map(|block| block.height.value()))
            );
            println!("node at:     {}", height(status.node_height));
            println!(
                "caught up:   {}",
                if status.is_synced { "yes" } else { "no" }
            );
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
            println!("time-locked: {}", npt(balance.time_locked));
            println!("unconfirmed: {}", npt(balance.unconfirmed));
            if !balance.other_coins.is_empty() {
                println!("with others: {}", npt(balance.with_other_coins));
                println!("Other coins, which only their contract can spend:");
            }
            for coins in balance.other_coins {
                if let Some(description) = coins.description {
                    println!("  {description}");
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
                .call("defi_receive", api::AccountRequest { account })
                .await?;
            println!("{}", receive.address);
        }
        Command::Send {
            address,
            amount,
            fee: typed_fee,
        } => {
            let request = api::SendRequest {
                payments: vec![api::Payment {
                    address,
                    amount: amount.into(),
                }],
                fee: fee(typed_fee),
                account,
            };
            print_sent(client.call("defi_send", request).await?);
        }
        Command::Consolidate { fee: typed_fee } => {
            let request = api::ConsolidateRequest {
                fee: fee(typed_fee),
                account,
            };
            print_sent(client.call("defi_consolidate", request).await?);
        }
        Command::Cancel { id } => {
            let _: serde_json::Value = client
                .call("defi_cancel", api::CancelRequest { id })
                .await?;
            println!("cancelled");
        }
        Command::History { page } => {
            let request = api::HistoryRequest { page, account };
            print_history(client.call("defi_history", request).await?);
        }
        Command::Rescan => {
            let _: serde_json::Value = client.call("defi_rescan", json!([])).await?;
            println!("scanning the chain again; `status` shows how far the wallet is");
        }
    }
    Ok(())
}

/// `amount` in NPT, exact to the last nau, without trailing zeros.
fn npt(amount: RpcNativeCurrencyAmount) -> String {
    let digits = amount.0.display_lossless();
    let digits = digits.trim_end_matches('0').trim_end_matches('.');
    format!("{digits} NPT")
}

fn date(timestamp: Option<Timestamp>) -> String {
    timestamp.map_or("never".to_owned(), |timestamp| timestamp.standard_format())
}

fn print_sent(sent: api::Sent) {
    println!("id:      {}", sent.id.to_hex());
    println!("fee:     {}", npt(sent.fee));
    println!("retires: {}", date(sent.retirement));
}

/// The coins besides NPT, each after a comma.
fn others(coins: &[api::OtherCoins]) -> String {
    coins
        .iter()
        .map(|coins| match &coins.description {
            Some(description) => format!(", {description}"),
            None => format!(", coins of type script {}", coins.type_script_hash.to_hex()),
        })
        .collect()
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
        let status = match transaction.status {
            TransactionStatus::Drafted => "waiting for its contract".to_owned(),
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
        match transaction.contract {
            Some(contract) => println!("    by:     {contract}"),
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
