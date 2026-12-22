//! `neptune-sofun`, the SOFuN plugin of `neptune-defi`.
//!
//! It connects to `neptune-defi`, keeps the order book of SOFuN orders in step
//! with the chain, and has `neptune-core` fill the best order in every block
//! it composes. It also deposits into vaults and withdraws from them, with the
//! coins of `neptune-defi-wallet`, and serves that on 127.0.0.1.

use std::error::Error;
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use neptune_defi::cookie;
use neptune_defi::plugin;
use neptune_defi::plugin::Answer;
use neptune_defi::plugin::Event;
use neptune_defi::standing_swap_order::sofun::plugin::SofunPlugin;
use neptune_defi::standing_swap_order::sofun::plugin::SUBSCRIPTIONS;
use neptune_defi::vault::service;
use neptune_defi::vault::service::VaultService;
use neptune_defi::wallet::api;
use neptune_primitives::block_height::BlockHeight;
use neptune_primitives::data_directory::DataDirectory;
use neptune_primitives::network::Network;
use neptune_rpc_client::http::HttpClient;
use tokio::net::TcpListener;

#[derive(Debug, Parser)]
#[clap(about)]
struct Args {
    /// The network neptune-core runs on, as given to neptune-defi.
    #[clap(long, short, default_value = "main")]
    network: Network,

    /// neptune-core's data directory, as given to neptune-defi, which holds
    /// the plugin cookie.
    #[clap(long, value_name = "DIR")]
    data_dir: Option<PathBuf>,

    /// Where neptune-defi listens for plugins.
    #[clap(long, default_value_t = plugin::DEFAULT_ADDRESS, value_name = "ADDR")]
    plugin_address: SocketAddr,

    /// How many blocks deep a reorganization may go for the book to follow
    /// it, and how long the book keeps closed orders.
    #[clap(long, default_value = "100")]
    depth: usize,

    /// The port on 127.0.0.1 where neptune-sofun serves its JSON-RPC interface.
    #[clap(long, default_value_t = service::DEFAULT_PORT)]
    port: u16,

    /// The port on 127.0.0.1 where neptune-defi-wallet serves its JSON-RPC
    /// interface.
    #[clap(long, default_value_t = api::DEFAULT_PORT)]
    wallet_port: u16,

    /// The height from which to look for vaults, at every start. Vaults created
    /// in an earlier block are not found.
    #[clap(long, default_value = "0", value_name = "HEIGHT")]
    vault_birthday: u64,
}

#[tokio::main]
async fn main() -> ExitCode {
    match run(Args::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("neptune-sofun: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run(args: Args) -> Result<(), Box<dyn Error>> {
    let data_directory = DataDirectory::get(args.data_dir, args.network)
        .map_err(|error| format!("cannot determine neptune-core's data directory: {error}"))?;
    let mut connection = plugin::connect(
        args.plugin_address,
        &plugin::cookie_path(&data_directory),
        "sofun",
        SUBSCRIPTIONS.to_vec(),
    )
    .await
    .map_err(|error| {
        format!(
            "cannot connect to neptune-defi on {}: {error}",
            args.plugin_address
        )
    })?;
    let client = HttpClient::new(format!("http://{}", connection.rpc()));

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, args.port))
        .await
        .map_err(|error| format!("cannot listen on port {}: {error}", args.port))?;
    let cookie = cookie::write(&service::cookie_path(&data_directory))?;
    let settings = service::Settings {
        wallet_url: format!("http://127.0.0.1:{}", args.wallet_port),
        wallet_directory: api::wallet_directory(&data_directory),
        server: api::DappServer {
            port: args.port,
            token: plugin::cookie_hex(&cookie),
        },
        birthday: BlockHeight::from(args.vault_birthday),
        depth: args.depth,
    };
    let vaults = VaultService::new(settings, client.clone());
    let mut server = tokio::spawn(vaults.clone().serve(listener));
    let mut follower = tokio::spawn({
        let vaults = vaults.clone();
        async move { vaults.follow().await }
    });
    tokio::spawn({
        let vaults = vaults.clone();
        async move { vaults.register_everywhere().await }
    });

    let mut sofun = SofunPlugin::new(client, args.network, args.depth)
        .await
        .map_err(|error| format!("cannot start: {error}"))?;
    // Start at the tip, as if notifications had been missed.
    let mut event = Some(Event::Lagged(0));
    while let Some(current) = event {
        vaults.notify();
        if let Event::Request(request) = &current {
            let answer = Answer::Error("neptune-sofun answers no requests yet".to_owned());
            connection.requester().respond(request.id, answer);
        }
        match sofun.on_event(&current).await {
            Ok(outcome) => eprintln!("neptune-sofun: {outcome:?}"),
            Err(error) => eprintln!("neptune-sofun: {error}"),
        }
        // The server and the follower run until the program ends, unless they
        // fail.
        event = tokio::select! {
            event = connection.next() => {
                event.map_err(|error| format!("lost neptune-defi: {error}"))?
            }
            result = &mut server => {
                return Err(format!("the JSON-RPC server stopped: {result:?}").into());
            }
            result = &mut follower => {
                return Err(format!("following the vaults stopped: {result:?}").into());
            }
        };
    }

    eprintln!("neptune-sofun: neptune-defi closed the connection");
    Ok(())
}
