//! `neptune-sofun-cli`, a command-line client of the vaults in `neptune-sofun`.

use std::error::Error;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use clap::Subcommand;
use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;
use neptune_defi::plugin::cookie_hex;
use neptune_defi::vault::service;
use neptune_defi::wallet::api;
use neptune_primitives::data_directory::DataDirectory;
use neptune_primitives::network::Network;
use neptune_rpc_api::api::client::transport::Transport;
use neptune_rpc_api::model::json::JsonError;
use neptune_rpc_client::http::HttpClient;
use serde_json::json;

/// A client of neptune-sofun, which must be running, as must
/// neptune-defi-wallet.
///
/// Connect neptune-sofun to the wallet first, with
/// `neptune-defi-wallet-cli connect sofun`.
#[derive(Debug, Parser)]
struct Args {
    /// The network, as given to neptune-sofun.
    #[clap(long, short, default_value = "main")]
    network: Network,

    /// neptune-core's data directory, as given to neptune-sofun.
    #[clap(long, value_name = "DIR")]
    data_dir: Option<PathBuf>,

    /// The port on 127.0.0.1 where neptune-sofun serves its JSON-RPC interface.
    #[clap(long, default_value_t = service::DEFAULT_PORT)]
    port: u16,

    /// The account of the wallet that the command is about.
    #[clap(long, default_value = "0", global = true)]
    account: u32,

    #[clap(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Show the vNPT that the account can spend now.
    Balance,

    /// Deposit NPT into a vault, for as much vNPT.
    Deposit {
        #[clap(value_parser = api::parse_amount)]
        amount: NativeCurrencyAmount,
    },

    /// Withdraw NPT from a vault, for as much vNPT.
    Withdraw {
        #[clap(value_parser = api::parse_amount)]
        amount: NativeCurrencyAmount,
    },

    /// Send vNPT to an address.
    Send {
        address: String,
        #[clap(value_parser = api::parse_amount)]
        amount: NativeCurrencyAmount,
    },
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

async fn run(args: Args) -> Result<(), Box<dyn Error>> {
    let data_directory = DataDirectory::get(args.data_dir, args.network)?;
    let cookie_path = service::cookie_path(&data_directory);
    let cookie = std::fs::read(&cookie_path).map_err(|error| {
        format!(
            "cannot read neptune-sofun's cookie in {}; is it running? {error}",
            cookie_path.display()
        )
    })?;
    let client = HttpClient::with_bearer_token(
        format!("http://127.0.0.1:{}", args.port),
        &cookie_hex(&cookie),
    );

    let account = args.account;
    let of_amount = |amount: NativeCurrencyAmount| {
        json!(service::AmountRequest {
            amount: amount.into(),
            account,
        })
    };
    let (method, params) = match args.command {
        Command::Balance => ("vault_balance", json!(api::AccountRequest { account })),
        Command::Deposit { amount } => ("vault_deposit", of_amount(amount)),
        Command::Withdraw { amount } => ("vault_withdraw", of_amount(amount)),
        Command::Send { address, amount } => {
            let amount = amount.into();
            let request = service::SendRequest {
                address,
                amount,
                account,
            };
            ("vault_send", json!(request))
        }
    };
    let result = client
        .call(method, params)
        .await
        .map_err(|error| match error {
            JsonError::Custom { message, .. } => message,
            JsonError::ConnectionFailed { message } => {
                format!("cannot reach neptune-sofun; is it running? {message}")
            }
            error => error.to_string(),
        })?;

    if method == "vault_balance" {
        let balance: service::Balance = serde_json::from_value(result)?;
        println!(
            "available:              {} vNPT",
            api::exact(balance.available.0)
        );
        println!(
            "most in one withdrawal: {} NPT",
            api::exact(balance.largest_vault.0)
        );
    } else {
        let asked: service::Asked = serde_json::from_value(result)?;
        let id = asked.id.to_hex();
        println!("Asked the wallet for transaction {id}.");
        println!("Unless you always allow sofun, approve it within 30 minutes:");
        println!("neptune-defi-wallet-cli --account {account} approve {id}");
    }
    Ok(())
}
