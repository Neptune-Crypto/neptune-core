//! `neptune-sofun`, the SOFuN plugin of `neptune-defi`.
//!
//! It connects to `neptune-defi`, keeps the order book of SOFuN orders in step
//! with the chain, and has `neptune-core` fill the best order in every block
//! it composes, whose vNPT goes to an address of `neptune-defi-wallet`. It also
//! deposits into vaults and withdraws from them, with the coins of
//! `neptune-defi-wallet`, which passes on what the user asks for.

use std::error::Error;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use neptune_defi::plugin;
use neptune_defi::plugin::Event;
use neptune_defi::standing_swap_order::sofun::plugin::SofunPlugin;
use neptune_defi::standing_swap_order::sofun::plugin::SUBSCRIPTIONS;
use neptune_defi::vault::service;
use neptune_defi::vault::service::VaultService;
use neptune_defi::wallet::api;
use neptune_defi::wallet::session;
use neptune_primitives::block_height::BlockHeight;
use neptune_primitives::data_directory::DataDirectory;
use neptune_primitives::network::Network;
use neptune_rpc_client::http::HttpClient;
use tokio::sync::mpsc;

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

    /// The account of neptune-defi-wallet that receives the vNPT of the orders
    /// filled. Connect neptune-sofun to it, or no order is filled.
    #[clap(long, default_value = "0", value_name = "ACCOUNT")]
    composer_account: u32,

    /// The least vNPT for which to give up one NPT that is time-locked for three
    /// years, from 0 to 1. An order is filled only if it offers at least this
    /// fraction of the time-locked NPT it demands. Digits after the sixth
    /// decimal are rounded. Without it, no order is filled.
    #[clap(long, value_name = "FRACTION", value_parser = api::parse_fraction)]
    min_offer: Option<f64>,

    /// The height of the first block to read, at every start. Vaults created and
    /// orders placed in an earlier block are not found.
    #[clap(long, default_value = "0", value_name = "HEIGHT")]
    scan_from: u64,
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
        service::DAPP,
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

    let settings = service::Settings {
        requester: connection.requester(),
        wallet_directory: api::wallet_directory(&data_directory),
        scan_from: BlockHeight::from(args.scan_from),
        depth: args.depth,
    };
    let vaults = VaultService::new(settings, client.clone());
    let mut follower = tokio::spawn({
        let vaults = vaults.clone();
        async move { vaults.follow().await }
    });
    tokio::spawn({
        let vaults = vaults.clone();
        async move { vaults.register_everywhere().await }
    });

    let mut sofun = SofunPlugin::new(client, args.network, args.depth, args.min_offer)
        .await
        .map_err(|error| format!("cannot start: {error}"))?;
    if args.min_offer.is_none() {
        eprintln!("neptune-sofun: filling no orders, since --min-offer is not given");
    }
    let (to_sofun, mut events) = mpsc::unbounded_channel();
    // Start at the tip, as if notifications had been missed.
    to_sofun.send(Event::Lagged(0))?;
    let mut filler = tokio::spawn({
        let vaults = vaults.clone();
        async move {
            while let Some(event) = events.recv().await {
                let address = vaults.receiving_address(args.composer_account);
                match sofun.on_event(&event, address).await {
                    Ok(outcome) => eprintln!("neptune-sofun: {outcome:?}"),
                    Err(error) => eprintln!("neptune-sofun: {error}"),
                }
            }
        }
    });

    // Requests are answered here, and do not wait for the orders. The filler and
    // the follower run until the program ends, unless they fail.
    loop {
        let event = tokio::select! {
            event = connection.next() => {
                event.map_err(|error| format!("lost neptune-defi: {error}"))?
            }
            result = &mut filler => {
                return Err(format!("filling orders stopped: {result:?}").into());
            }
            result = &mut follower => {
                return Err(format!("following the chain stopped: {result:?}").into());
            }
        };
        match event {
            Some(Event::Request(request)) => {
                session::answer(&vaults, request, connection.requester());
            }
            Some(event) => {
                vaults.notify();
                to_sofun.send(event)?;
            }
            None => break,
        }
    }

    eprintln!("neptune-sofun: neptune-defi closed the connection");
    Ok(())
}
