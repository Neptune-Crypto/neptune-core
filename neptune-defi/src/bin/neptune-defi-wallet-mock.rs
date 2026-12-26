//! A stand-in for `neptune-defi-wallet` that answers the user's clients from
//! made-up accounts, without a node, so that a client can be tried by hand.

use std::error::Error;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use neptune_defi::cookie;
use neptune_defi::wallet::api;
use neptune_defi::wallet::mock;
use neptune_primitives::data_directory::DataDirectory;
use neptune_primitives::network::Network;
use tokio::net::TcpListener;

#[derive(Debug, Parser)]
#[clap(about = "Answers neptune-defi-wallet's clients from made-up accounts")]
struct Args {
    /// The network, as given to the client.
    #[clap(long, short, default_value = "main")]
    network: Network,

    /// The data directory, as given to the client, where the cookie is written.
    #[clap(long, value_name = "DIR")]
    data_dir: Option<PathBuf>,

    /// The port on 127.0.0.1 where the clients connect.
    #[clap(long, default_value_t = api::DEFAULT_PORT)]
    port: u16,

    /// Make what spends take this password. It shows in the list of processes,
    /// so pick one used nowhere else.
    #[clap(long)]
    password: Option<String>,
}

#[tokio::main]
async fn main() -> ExitCode {
    match run(Args::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("neptune-defi-wallet-mock: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run(args: Args) -> Result<(), Box<dyn Error>> {
    let data_directory = DataDirectory::get(args.data_dir, args.network)?;
    // Listening first keeps the mock from overwriting the cookie of a
    // neptune-defi-wallet that runs.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, args.port))
        .await
        .map_err(|error| format!("cannot listen on port {}: {error}", args.port))?;
    let cookie_path = api::cookie_path(&data_directory);
    std::fs::create_dir_all(cookie_path.parent().expect("the cookie is in a directory"))?;
    let cookie = cookie::write(&cookie_path)?;
    eprintln!(
        "neptune-defi-wallet-mock: serving {} on 127.0.0.1:{}, cookie in {}",
        args.network,
        args.port,
        cookie_path.display()
    );
    mock::serve(listener, cookie, args.network, args.password.as_deref()).await;
    Ok(())
}
