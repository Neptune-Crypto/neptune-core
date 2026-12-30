//! A RegTest node for tests that play a plugin.

use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::time::Duration;

use clap::Parser;
use neptune_cash::api::export::GlobalStateLock;
use neptune_cash::application::config::cli_args::Args;
use neptune_consensus::block::Block;
use neptune_primitives::data_directory::DataDirectory;
use neptune_primitives::network::Network;
use neptune_rpc_api::api::ops::Namespace;
use neptune_rpc_client::http::HttpClient;
use neptune_wallet::secret_key_material::SecretKeyMaterial;
use neptune_wallet::wallet_file::WalletFile;
use neptune_wallet::wallet_file::WalletFileContext;
use tokio::net::TcpListener;

pub const NETWORK: Network = Network::RegTest;

/// A port on which nothing listens.
///
/// It is below the ports that operating systems give to outgoing connections
/// and to listeners that ask for any port. One of those could be taken by a
/// test running in parallel before the caller listens on it.
pub async fn free_port() -> u16 {
    loop {
        let port = rand::random_range(10_000..32_000);
        if TcpListener::bind((Ipv4Addr::UNSPECIFIED, port))
            .await
            .is_ok()
        {
            return port;
        }
    }
}

/// A RegTest node with a fresh wallet, serving the JSON-RPC namespaces
/// `neptune-defi` enables, with unrestricted access.
#[allow(dead_code, reason = "not every test binary starts a default node")]
pub async fn start_node() -> (HttpClient, GlobalStateLock) {
    start_node_with_flags(&[]).await
}

/// A node as [`start_node`] starts it, with the command-line flags `flags`
/// as well.
pub async fn start_node_with_flags(flags: &[&str]) -> (HttpClient, GlobalStateLock) {
    start(flags, None).await
}

/// A node as [`start_node`] starts it, whose wallet is that of the 18-word
/// `phrase`, as `neptune-cli import-seed-phrase` makes it.
#[allow(
    dead_code,
    reason = "not every test binary starts a node from a phrase"
)]
pub async fn start_node_from_phrase(phrase: &str) -> (HttpClient, GlobalStateLock) {
    let secret = SecretKeyMaterial::from_phrase(phrase.split_whitespace()).unwrap();
    start_node_with_secret(secret).await
}

/// A node as [`start_node`] starts it, whose wallet is that of `secret`.
#[allow(
    dead_code,
    reason = "not every test binary starts a node from a secret"
)]
pub async fn start_node_with_secret(secret: SecretKeyMaterial) -> (HttpClient, GlobalStateLock) {
    start(&[], Some(secret)).await
}

async fn start(flags: &[&str], secret: Option<SecretKeyMaterial>) -> (HttpClient, GlobalStateLock) {
    let mut args = Args::parse_from(["neptune-core"].iter().chain(flags));
    args.network = NETWORK;
    args.peer_port = free_port().await;
    args.quic_port = free_port().await;
    args.tcp_port = free_port().await;
    args.rpc_port = free_port().await;
    let rpc_address = SocketAddr::from((Ipv4Addr::LOCALHOST, free_port().await));
    args.listen_rpc = Some(rpc_address);
    args.rpc_modules = vec![
        Namespace::Node,
        Namespace::Network,
        Namespace::Chain,
        Namespace::Archival,
        Namespace::Mempool,
        Namespace::Mining,
        Namespace::Wallet,
        Namespace::Personal,
    ];
    args.unsafe_rpc = true;
    args.data_dir = Some(
        std::env::temp_dir()
            .join("neptune-defi-tests")
            .join(format!("{:016x}", rand::random::<u64>())),
    );
    if let Some(secret) = secret {
        let data_directory = DataDirectory::get(args.data_dir.clone(), NETWORK).unwrap();
        let wallet_directory = data_directory.wallet_directory_path();
        std::fs::create_dir_all(&wallet_directory).unwrap();
        let wallet_file = WalletFileContext::wallet_secret_path(&wallet_directory);
        WalletFile::new(secret).save_to_disk(&wallet_file).unwrap();
    }

    let mut main_loop = neptune_cash::initialize(args, None).await.unwrap();
    let state = main_loop.global_state_lock();
    tokio::spawn(async move { main_loop.run().await.unwrap() });

    // The RPC server needs a moment to start listening.
    tokio::time::sleep(Duration::from_secs(1)).await;

    (HttpClient::new(format!("http://{rpc_address}")), state)
}

/// Have the node mine one block on its tip, and return that block.
pub async fn mine_block(state: &mut GlobalStateLock) -> Block {
    state
        .api_mut()
        .regtest_mut()
        .mine_blocks_to_wallet(1, false)
        .await
        .unwrap();
    state.lock_guard().await.chain.tip().clone()
}
