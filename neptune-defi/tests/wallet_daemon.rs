//! The wallet's daemon and its command-line client, against a RegTest node and
//! `neptune-defi`'s server for plugins, which sends the notifications the test
//! chooses.

use std::future::ready;
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Output;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use neptune_cash::api::export::GlobalStateLock;
use neptune_consensus::block::Block;
use neptune_consensus::block::MINING_REWARD_TIME_LOCK_PERIOD;
use neptune_consensus::proof_abstractions::tasm::program::TritonProgram;
use neptune_consensus::transaction::announcement::Announcement;
use neptune_consensus::transaction::lock_script::LockScriptAndWitness;
use neptune_consensus::transaction::primitive_witness::SaltedUtxos;
use neptune_consensus::transaction::transaction_kernel::TransactionKernel;
use neptune_consensus::transaction::transparent_input::TransparentInput;
use neptune_consensus::transaction::utxo::Coin;
use neptune_consensus::transaction::utxo::Utxo;
use neptune_consensus::transaction::utxo_triple::UtxoTriple;
use neptune_consensus::type_scripts::native_currency::NativeCurrency;
use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;
use neptune_defi::chain::BlockId;
use neptune_defi::chain::ObservedBlock;
use neptune_defi::cookie;
use neptune_defi::cookie::Cookie;
use neptune_defi::driver::Driver;
use neptune_defi::plugin;
use neptune_defi::plugin::relay::Relay;
use neptune_defi::plugin::relay::ANSWER_LIMIT;
use neptune_defi::plugin::server;
use neptune_defi::plugin::Event;
use neptune_defi::plugin::Kind;
use neptune_defi::plugin::Notification;
use neptune_defi::standing_swap_order::order_book::OrderId;
use neptune_defi::standing_swap_order::sofun::own::BidKeys;
use neptune_defi::standing_swap_order::sofun::plugin::Outcome;
use neptune_defi::standing_swap_order::sofun::plugin::SofunPlugin;
use neptune_defi::standing_swap_order::sofun::service::BidRow;
use neptune_defi::standing_swap_order::sofun::service::MarketPoint;
use neptune_defi::standing_swap_order::sofun::Sofun;
use neptune_defi::standing_swap_order::sofun::SofunParams;
use neptune_defi::standing_swap_order::sofun::NUM_GRID_POINTS;
use neptune_defi::standing_swap_order::sso_lock_script::sha3_256;
use neptune_defi::standing_swap_order::StandingSwapOrder;
use neptune_defi::vault::service;
use neptune_defi::vault::service::VaultService;
use neptune_defi::vault::vault_lock_script;
use neptune_defi::vault::Vault;
use neptune_defi::vault::VaultAnnouncement;
use neptune_defi::vault::VaultState;
use neptune_defi::wallet::address::LockScriptHashAddress;
use neptune_defi::wallet::api;
use neptune_defi::wallet::api::TransactionStatus;
use neptune_defi::wallet::approval::prove;
use neptune_defi::wallet::approval::Approver;
use neptune_defi::wallet::client::UserClient;
use neptune_defi::wallet::daemon::Failure;
use neptune_defi::wallet::daemon::Job;
use neptune_defi::wallet::daemon::Settings;
use neptune_defi::wallet::daemon::Wallet;
use neptune_defi::wallet::daemon::APPROVAL_LIMIT;
use neptune_defi::wallet::keys::write_key_file;
use neptune_defi::wallet::keys::CoinTypeNode;
use neptune_defi::wallet::keys::LockHash;
use neptune_defi::wallet::keys::Phrase;
use neptune_defi::wallet::keys::SeedManager;
use neptune_defi::wallet::keys::StoredNode;
use neptune_defi::wallet::methods::to_the_minute;
use neptune_defi::wallet::methods::Method;
use neptune_defi::wallet::methods::MethodResult;
use neptune_defi::wallet::methods::Shown;
use neptune_defi::wallet::scan::Scanner;
use neptune_defi::wallet::screens::wallet_screens;
use neptune_defi::wallet::screens::Screen;
use neptune_defi::wallet::session;
use neptune_defi::wallet::session::Answerer;
use neptune_defi::wallet::session::Asker;
use neptune_defi::wallet::session::CallError;
use neptune_defi::wallet::session::DappSession;
use neptune_defi::wallet::session::Sessions;
use neptune_defi::wallet::session::WALLET;
use neptune_defi::wallet::state::load;
use neptune_defi::wallet::state::Accounts;
use neptune_primitives::block_height::BlockHeight;
use neptune_primitives::data_directory::DataDirectory;
use neptune_primitives::mast_hash::MastHash;
use neptune_primitives::timestamp::Timestamp;
use neptune_rpc_api::api::rpc::RpcApi;
use neptune_rpc_api::model::common::RpcBFieldElements;
use neptune_rpc_api::model::mining::RpcPrimitiveWitness;
use neptune_rpc_api::model::wallet::transaction::RpcCoin;
use neptune_rpc_client::http::HttpClient;
use neptune_wallet::address::generation_address::GenerationSpendingKey;
use neptune_wallet::transaction_details::TransactionDetails;
use neptune_wallet::transaction_output::TxOutput;
use neptune_wallet::unlocked_utxo::UnlockedUtxo;
use neptune_wallet::wallet_entropy::WalletEntropy;
use num_traits::CheckedSub;
use serde_json::json;
use serde_json::Value;
use tasm_lib::prelude::Digest;
use tasm_lib::triton_vm::prelude::BFieldCodec;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::net::TcpStream;
use tokio::process::Child;
use tokio::process::Command;
use tokio::sync::broadcast;
use tokio::sync::mpsc;
use tokio::sync::watch;

use common::free_port;
use common::mine_block;
use common::start_node;
use common::start_node_from_phrase;
use common::start_node_with_secret;
use common::NETWORK;

mod common;

const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon \
    abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
    abandon abandon abandon abandon abandon art";

/// BIP-39's test vector for 24 bytes of `0x7f`.
const EIGHTEEN_WORDS: &str = "legal winner thank year wave sausage worth useful legal winner \
    thank year wave sausage worth useful legal will";

const PATIENCE: Duration = Duration::from_secs(60);

/// Where plugins connect, and the cookie they need.
#[derive(Clone)]
struct Plugins {
    defi: SocketAddr,
    cookie_path: PathBuf,
}

impl Plugins {
    async fn connect(&self, name: &str) -> plugin::Connection {
        plugin::connect(self.defi, &self.cookie_path, name, vec![Kind::Block])
            .await
            .unwrap()
    }
}

/// A name that no other plugin has.
fn random_name() -> String {
    format!("test-{:016x}", rand::random::<u64>())
}

/// A RegTest node of four blocks, and `neptune-defi`'s server for plugins.
struct Setup {
    state: GlobalStateLock,
    data_directory: DataDirectory,
    data_dir: PathBuf,
    rpc: SocketAddr,
    defi: SocketAddr,
    notifications: broadcast::Sender<Notification>,
}

impl Setup {
    async fn new() -> Self {
        Self::on(start_node().await.1, 4).await
    }

    /// A setup whose node's wallet is that of the 18-word `phrase`.
    async fn from_phrase(phrase: &str) -> Self {
        Self::on(start_node_from_phrase(phrase).await.1, 4).await
    }

    /// A setup whose node's wallet is the devnet wallet, which holds premine
    /// UTXO 0, on a chain of the genesis block alone.
    async fn premine_holder() -> Self {
        let secret = WalletEntropy::devnet_wallet().into();
        Self::on(start_node_with_secret(secret).await.1, 0).await
    }

    /// The setup of the node with state `state`, once it mined `blocks` blocks.
    async fn on(mut state: GlobalStateLock, blocks: usize) -> Self {
        for _ in 0..blocks {
            mine_block(&mut state).await;
        }
        let (data_dir, rpc) = {
            let guard = state.lock_guard().await;
            let cli = guard.cli();
            (cli.data_dir.clone().unwrap(), cli.listen_rpc.unwrap())
        };
        let data_directory = DataDirectory::get(Some(data_dir.clone()), NETWORK).unwrap();
        let cookie = cookie::write(&plugin::cookie_path(&data_directory)).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let defi = listener.local_addr().unwrap();
        let (notifications, _) = broadcast::channel(100);
        tokio::spawn(server::serve(
            listener,
            server::Terms { cookie, rpc },
            Relay::new(ANSWER_LIMIT),
            notifications.clone(),
        ));
        Self {
            state,
            data_directory,
            data_dir,
            rpc,
            defi,
            notifications,
        }
    }

    fn plugins(&self) -> Plugins {
        Plugins {
            defi: self.defi,
            cookie_path: plugin::cookie_path(&self.data_directory),
        }
    }

    /// Have the node mine a block that includes the transactions of its
    /// mempool, and notify the wallet of it.
    async fn mine_mempool(&self) {
        self.state
            .clone()
            .api_mut()
            .regtest_mut()
            .mine_blocks_to_wallet(1, true)
            .await
            .unwrap();
        self.notify().await;
    }

    async fn notify(&self) {
        let id = self.state.lock_guard().await.chain.tip().hash();
        let notification = Notification {
            kind: Kind::Block,
            id,
        };
        self.notifications.send(notification).unwrap();
    }

    async fn wait_for_mempool(&self, len: usize) {
        eventually("the mempool fills", || async {
            (self.state.lock_guard().await.mempool().len() == len).then_some(())
        })
        .await;
    }

    /// A scanner of the node's 18-word phrase.
    fn scanner(&self) -> Scanner {
        let directory = self.data_directory.wallet_directory_path();
        Scanner::new(SeedManager::from_wallet_dat(&directory).unwrap(), 25, None)
    }
}

/// What `attempt` gives once it gives something.
async fn eventually<T, F: Future<Output = Option<T>>>(
    what: &str,
    mut attempt: impl FnMut() -> F,
) -> T {
    let polling = async {
        loop {
            if let Some(result) = attempt().await {
                return result;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(PATIENCE, polling)
        .await
        .unwrap_or_else(|_| panic!("in time, {what}"))
}

/// An address of someone else's.
fn elsewhere() -> String {
    GenerationSpendingKey::derive_from_seed(rand::random())
        .to_address()
        .to_bech32m(NETWORK)
        .unwrap()
}

/// The programs, run as a user runs them.
struct Programs<'a> {
    setup: &'a Setup,
    port: u16,
}

impl<'a> Programs<'a> {
    async fn new(setup: &'a Setup) -> Self {
        let port = free_port().await;
        Self { setup, port }
    }

    fn command(&self, program: &str) -> Command {
        let mut command = Command::new(program);
        command
            .args(["--network", "regtest", "--data-dir"])
            .arg(&self.setup.data_dir)
            .arg(format!("--port={}", self.port))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        command
    }

    /// Start the wallet with `args`, and type `input`.
    async fn spawn_wallet(&self, args: &[&str], input: &str) -> Child {
        let mut child = self
            .command(env!("CARGO_BIN_EXE_neptune-defi-wallet"))
            .arg(format!("--plugin-address={}", self.setup.defi))
            .args(args)
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(input.as_bytes()).await.unwrap();
        child
    }

    /// Run the wallet until it exits by itself, and return whether it
    /// succeeded and what it said.
    async fn run_wallet(&self, args: &[&str], input: &str) -> (bool, String) {
        let child = self.spawn_wallet(args, input).await;
        let output = tokio::time::timeout(PATIENCE, child.wait_with_output())
            .await
            .expect("the wallet exits")
            .unwrap();
        result(output)
    }

    /// Start the wallet, and wait until it has caught up.
    async fn start_wallet(&self, input: &str) -> Child {
        let wallet = self.spawn_wallet(&[], input).await;
        self.wait_until_caught_up().await;
        wallet
    }

    async fn wait_until_caught_up(&self) {
        let height = self
            .setup
            .state
            .lock_guard()
            .await
            .chain
            .tip()
            .header()
            .height;
        eventually("the wallet catches up", || async {
            let (_, status) = self.cli(&["status"]).await;
            let is_at_tip = status.contains(&format!("wallet at:   {height}\n"));
            (is_at_tip && status.contains("caught up:   yes")).then_some(())
        })
        .await;
    }

    async fn cli(&self, args: &[&str]) -> (bool, String) {
        let output = self
            .command(env!("CARGO_BIN_EXE_neptune-defi-wallet-cli"))
            .args(args)
            .output()
            .await
            .unwrap();
        result(output)
    }

    /// Run the client, type `input`, and return whether it succeeded and what it
    /// said.
    async fn cli_typing(&self, args: &[&str], input: &str) -> (bool, String) {
        let client = env!("CARGO_BIN_EXE_neptune-defi-wallet-cli");
        let mut child = self.command(client).args(args).spawn().unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(input.as_bytes()).await.unwrap();
        drop(stdin);
        result(child.wait_with_output().await.unwrap())
    }

    /// The output of a command that succeeds.
    async fn ok(&self, args: &[&str]) -> String {
        let (success, output) = self.cli(args).await;
        assert!(success, "{args:?}: {output}");
        output
    }

    /// The error of a command that fails.
    async fn refused(&self, args: &[&str]) -> String {
        let (success, output) = self.cli(args).await;
        assert!(!success, "{args:?}: {output}");
        output
    }

    /// Wait until the history contains `text`.
    async fn wait_for_history(&self, text: &str) {
        eventually(text, || async {
            self.ok(&["history"]).await.contains(text).then_some(())
        })
        .await;
    }
}

fn result(output: Output) -> (bool, String) {
    let text = [output.stdout, output.stderr].concat();
    (output.status.success(), String::from_utf8(text).unwrap())
}

/// The value of the line `name: value` in `output`.
fn start_sofun(setup: &Setup) -> Child {
    Command::new(env!("CARGO_BIN_EXE_neptune-sofun"))
        .args(["--network", "regtest", "--data-dir"])
        .arg(&setup.data_dir)
        .arg(format!("--plugin-address={}", setup.defi))
        .kill_on_drop(true)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

fn field(output: &str, name: &str) -> String {
    output
        .lines()
        .find_map(|line| line.trim().strip_prefix(&format!("{name}:")))
        .unwrap_or_else(|| panic!("no {name} in {output}"))
        .trim()
        .to_owned()
}

/// Every method works through the command line, for the coins of the node's
/// 18-word phrase: a payment to the wallet's own address is confirmed, after
/// which the wallet hands out another address; so is a consolidation; and the
/// transactions survive a rescan and a restart. Requests that make no sense are
/// refused and reserve nothing.
#[tokio::test(flavor = "multi_thread")]
async fn every_method_works_through_the_command_line() {
    let setup = Setup::new().await;
    let user = Programs::new(&setup).await;
    let wallet = user.start_wallet("").await;

    let balance = user.ok(&["balance"]).await;
    assert_ne!("0 NPT", field(&balance, "available"));
    assert!(balance.contains("NPT time-locked"), "{balance}");
    assert_eq!("0 NPT", field(&balance, "unconfirmed"));

    let address = user.ok(&["receive"]).await.trim().to_owned();
    assert!(address.starts_with("nolga"), "{address}");
    for (arguments, reason) in [
        (vec!["nolga1nonsense", "1"], "invalid address"),
        (vec![&address, "0"], "more than 0"),
        (vec![&address, "1", "--fee=-1"], "must not be negative"),
        (vec![&address, "41999999"], "at most"),
        (vec![&address, "42000000"], "at most"),
        (vec![&address, "42000001"], "too large"),
        (vec![&address, "."], "not an amount"),
        (vec![&address, "1", &address], "needs an amount after it"),
        (vec!["--", &address, "-1"], "more than 0"),
    ] {
        let error = user.refused(&[&["send"], &arguments[..]].concat()).await;
        assert!(error.contains(reason), "{arguments:?}: {error}");
    }
    assert_eq!(balance, user.ok(&["balance"]).await);

    // The client shows what the transaction does, and sends it only on "y".
    let send = ["send", &address, "1.5", "--fee", "0.25"];
    let (success, output) = user.cli_typing(&send, "n\n").await;
    assert!(!success && output.contains("not sent"), "{output}");
    // The address is the account's own, so only the fee is a cost.
    assert!(output.contains("costs:    0.25 NPT"), "{output}");
    assert!(output.contains("1.5 NPT, back to this account"), "{output}");
    assert_eq!(balance, user.ok(&["balance"]).await);
    let (success, sent) = user.cli_typing(&send, "y\n").await;
    assert!(success, "{sent}");
    let sent_id = field(&sent, "id");
    assert_eq!("0.25 NPT", field(&sent, "fee"));
    user.wait_for_history("status: submitted").await;
    // What comes back is change, which is available, and not unconfirmed.
    let pending = user.ok(&["balance"]).await;
    assert_eq!("0 NPT", field(&pending, "unconfirmed"));
    assert_ne!(field(&balance, "available"), field(&pending, "available"));
    let error = user.refused(&["cancel", &sent_id]).await;
    assert!(error.contains("was submitted"), "{error}");
    let unknown = Digest::default().to_hex();
    let error = user.refused(&["cancel", &unknown]).await;
    assert!(error.contains("no such transaction"), "{error}");

    setup.wait_for_mempool(1).await;
    setup.mine_mempool().await;
    user.wait_for_history("status: confirmed in block 5").await;
    let history = user.ok(&["history"]).await;
    assert!(history.contains("block 5: 1.5 NPT\n"), "{history}");
    assert!(history.contains(", change"), "{history}");
    assert!(
        history.contains(&format!("1.5 NPT to {address}")),
        "{history}"
    );
    let beyond = user.ok(&["history", "1"]).await;
    assert_eq!("Received:\nTransactions:\n", beyond);
    assert_ne!(address, user.ok(&["receive"]).await.trim());

    let consolidated = user.ok(&["consolidate", "--yes"]).await;
    assert_ne!(sent_id, field(&consolidated, "id"));
    user.wait_for_history("status: submitted").await;
    setup.wait_for_mempool(1).await;
    setup.mine_mempool().await;
    user.wait_for_history("status: confirmed in block 6").await;

    let balance = user.ok(&["balance"]).await;
    assert_eq!("0 NPT", field(&balance, "unconfirmed"));
    let history = user.ok(&["history"]).await;
    user.ok(&["rescan"]).await;
    user.wait_until_caught_up().await;
    assert_eq!(balance, user.ok(&["balance"]).await);
    assert_eq!(history, user.ok(&["history"]).await);

    // A second wallet would overwrite the state of the first.
    let (success, error) = user.run_wallet(&[], "").await;
    assert!(!success && error.contains("another wallet"), "{error}");
    user.wait_until_caught_up().await;

    drop(wallet);
    let _wallet = eventually("the wallet restarts", || async {
        let mut wallet = user.spawn_wallet(&[], "").await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        wallet.try_wait().unwrap().is_none().then_some(wallet)
    })
    .await;
    user.wait_until_caught_up().await;
    assert_eq!(balance, user.ok(&["balance"]).await);
    assert_eq!(history, user.ok(&["history"]).await);

    // A dapp's transaction, which the user approves.
    let token_file = user.ok(&["connect", DAPP]).await;
    let token_file = token_file.trim().into();
    let dapp = Dapp::open(&setup.plugins(), WALLET, DAPP, 0, token_file)
        .await
        .unwrap();
    let request = api::TransactRequest {
        note: Some("for a test".to_owned()),
        ..paying(&elsewhere(), 1)
    };
    let id = dapp.ask_for(&request).await;
    let pending = user.ok(&["pending"]).await;
    assert!(pending.starts_with(&id.to_hex()), "{pending}");
    assert_eq!(DAPP, field(&pending, "by"));
    assert_eq!("for a test", field(&pending, "the dapp says"));
    let approve = ["approve", &id.to_hex()];
    let (success, output) = user.cli_typing(&approve, "\n").await;
    assert!(!success && output.contains("not approved"), "{output}");
    assert_eq!(pending, user.ok(&["pending"]).await);
    let (success, output) = user.cli_typing(&approve, "y\n").await;
    assert!(success && output.starts_with(&pending), "{output}");
    assert_eq!("", user.ok(&["pending"]).await);
    setup.wait_for_mempool(1).await;
}

/// An imported 24-word phrase gives the wallet an account of its own, whose
/// files open only with the password. It is imported only if the password
/// is typed twice alike, and never over another one.
#[tokio::test(flavor = "multi_thread")]
async fn an_imported_phrase_is_opened_by_its_password() {
    let setup = Setup::new().await;
    let user = Programs::new(&setup).await;
    let import = ["--import-phrase"];

    // The phrase is typed one word per line.
    let lines = PHRASE.split_whitespace().collect::<Vec<_>>().join("\n");
    let unchecked = ["abandon"; 24].join("\n");
    for (input, reason) in [
        (format!("{lines}\none\nother\n"), "passwords differ"),
        (format!("{unchecked}\n\n\n"), "checksum"),
    ] {
        let (success, error) = user.run_wallet(&import, &input).await;
        assert!(!success && error.contains(reason), "{error}");
    }
    let typed = format!("{lines}\nsecret\nsecret\n");
    let (success, output) = user.run_wallet(&import, &typed).await;
    assert!(success, "{output}");
    let (success, error) = user.run_wallet(&import, &typed).await;
    assert!(!success && error.contains("already"), "{error}");

    let (success, error) = user.run_wallet(&[], "guess\n").await;
    assert!(!success && error.contains("password"), "{error}");

    let _wallet = user.start_wallet("secret\n").await;
    let address = user.ok(&["receive"]).await;
    assert!(address.starts_with("nolsa"), "{address}");
    assert_eq!("0 NPT", field(&user.ok(&["balance"]).await, "available"));
    user.ok(&["label-account", "savings"]).await;
    assert_eq!("0 (savings): 0 NPT\n", user.ok(&["accounts"]).await);
    user.refused(&["create-account", "trading"]).await;
    user.refused(&["balance", "--account", "1"]).await;
    for (typed, reason) in [
        ("", "password"),
        ("guess\n", "password"),
        ("secret\n", "at most 0"),
    ] {
        let send = ["send", address.trim(), "1", "--yes"];
        let (success, error) = user.cli_typing(&send, typed).await;
        assert!(!success && error.contains(reason), "{error}");
    }

    let token_file = user.ok(&["connect", DAPP]).await;
    assert_eq!(32, std::fs::read(token_file.trim()).unwrap().len());
    let always_allow = ["always-allow", DAPP];
    let (success, error) = user.cli_typing(&always_allow, "guess\n").await;
    assert!(!success && error.contains("password"), "{error}");
    assert_eq!("vaults in account 0\n", user.ok(&["connections"]).await);
    let (success, output) = user.cli_typing(&always_allow, "secret\n").await;
    assert!(success, "{output}");
    assert_eq!(
        "vaults in account 0, always allowed: its transactions are sent without approval\n",
        user.ok(&["connections"]).await
    );
    user.ok(&["always-allow", DAPP, "--off"]).await;
    assert_eq!("vaults in account 0\n", user.ok(&["connections"]).await);
    user.ok(&["disconnect", DAPP]).await;
    assert_eq!("", user.ok(&["connections"]).await);

    // Without the dapp, the client knows none of its commands.
    for reason in ["not connected", "is it running?"] {
        let (success, error) = user.cli_typing(&["dapp", "sofun"], "").await;
        assert!(!success && error.contains(reason), "{error}");
        let _ = user.cli_typing(&["connect", "sofun"], "").await;
    }

    // With it, the client asks for the password while the dapp is always allowed.
    let _sofun = start_sofun(&setup);
    eventually("neptune-sofun describes its commands", || async {
        let (success, _) = user.cli_typing(&["dapp", "sofun"], "").await;
        success.then_some(())
    })
    .await;
    let (success, output) = user
        .cli_typing(&["always-allow", "sofun"], "secret\n")
        .await;
    assert!(success, "{output}");
    for (typed, is_right) in [("guess\n", false), ("secret\n", true)] {
        let deposit = ["dapp", "sofun", "vault_deposit", "1000"];
        let (success, error) = user.cli_typing(&deposit, typed).await;
        assert!(!success);
        assert_eq!(is_right, error.contains("can pay at most"), "{error}");
        assert_eq!(!is_right, error.contains("password is wrong"), "{error}");
    }

    let directory = api::wallet_directory(&setup.data_directory);
    let state = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap())
        .find(|entry| entry.file_name().to_string_lossy().starts_with("state-"))
        .unwrap();
    let state = std::fs::read(state.path()).unwrap();
    let is_readable = state.windows(5).any(|bytes| bytes == b"utxos");
    assert!(!is_readable, "the state is not encrypted");
}

/// A wallet in this process, whose requests to the node pass a gate the test
/// can close.
struct InProcess {
    wallet: Arc<Wallet<HttpClient>>,
    jobs: Option<mpsc::UnboundedReceiver<Job>>,
    client: Arc<UserClient>,
    address: SocketAddr,
    cookie: Cookie,
    gate: watch::Sender<bool>,
    plugins: Plugins,

    /// The name of the wallet as a plugin.
    name: String,
}

impl InProcess {
    async fn new(setup: &Setup, driver: Driver<Accounts>, state_path: PathBuf) -> Self {
        Self::with_signer(setup, driver, state_path, None).await
    }

    async fn with_signer(
        setup: &Setup,
        driver: Driver<Accounts>,
        state_path: PathBuf,
        signer: Option<CoinTypeNode>,
    ) -> Self {
        Self::with_key(setup, driver, state_path, signer, None, APPROVAL_LIMIT).await
    }

    async fn with_key(
        setup: &Setup,
        driver: Driver<Accounts>,
        state_path: PathBuf,
        signer: Option<CoinTypeNode>,
        approver: Option<Approver>,
        approval_limit: Timestamp,
    ) -> Self {
        let (gate, is_open) = watch::channel(true);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node = HttpClient::new(format!("http://{}", listener.local_addr().unwrap()));
        tokio::spawn(forward(listener, setup.rpc, is_open));

        let settings = Settings {
            network: NETWORK,
            birthday: BlockHeight::genesis(),
            signer,
            state_path,
            state_key: None,
            approver,
            approval_limit,
        };
        let (wallet, jobs) = Wallet::new(settings, node, driver);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = wallet.clone();
        let cookie: Cookie = rand::random();
        tokio::spawn(async move { server.serve(listener, cookie).await });
        Self {
            wallet,
            jobs: Some(jobs),
            client: Arc::new(UserClient::connect(address, &cookie).await.unwrap()),
            address,
            cookie,
            gate,
            plugins: setup.plugins(),
            name: random_name(),
        }
    }

    /// Connect to `neptune-defi`, answer dapps, and start following the chain.
    async fn join(&self) {
        let mut connection = self.plugins.connect(&self.name).await;
        let wallet = self.wallet.clone();
        tokio::spawn(async move { wallet.follow(&mut connection).await });
    }

    /// Follow the chain, and wait until the wallet has caught up.
    async fn follow(&self) {
        self.join().await;
        eventually("the wallet catches up", || async {
            let status: api::Status = self.ok("defi_status", json!([])).await;
            status.is_synced.then_some(())
        })
        .await;
    }

    fn start_prover(&mut self) {
        let wallet = self.wallet.clone();
        let jobs = self.jobs.take().unwrap();
        tokio::spawn(async move { wallet.prove_and_submit(jobs).await });
    }

    async fn ok<R: serde::de::DeserializeOwned>(&self, method: &str, params: Value) -> R {
        self.client.call(method, params).await.unwrap()
    }

    async fn refused(&self, method: &str, params: Value) -> Failure {
        match self.client.call::<Value>(method, params).await {
            Err(CallError::Refused(failure)) => failure,
            other => panic!("{method} is not refused: {other:?}"),
        }
    }

    async fn send(&self) -> Digest {
        let amount = NativeCurrencyAmount::coins(1).to_nau().to_string();
        let payments = json!([{ "address": elsewhere(), "amount": amount }]);
        let sent: api::Sent = self.ok("defi_send", json!([payments])).await;
        sent.id
    }

    async fn balance(&self) -> api::Balance {
        self.ok("defi_balance", json!([])).await
    }

    /// The transactions, newest first, with their states.
    async fn transactions(&self) -> Vec<(Digest, TransactionStatus)> {
        let history: api::History = self.ok("defi_history", json!([])).await;
        history
            .transactions
            .into_iter()
            .map(|transaction| (transaction.id, transaction.status))
            .collect()
    }

    async fn wait_for(&self, expected: &[(Digest, TransactionStatus)]) {
        eventually(&format!("{expected:?}"), || async {
            (self.transactions().await == expected).then_some(())
        })
        .await;
    }
}

/// Forward what arrives on `listener` to `node`, while the gate is open. Once the
/// gate is dropped closed, close the connections instead.
async fn forward(listener: TcpListener, node: SocketAddr, is_open: watch::Receiver<bool>) {
    loop {
        let (client, _) = listener.accept().await.unwrap();
        let mut is_open = is_open.clone();
        tokio::spawn(async move {
            let (mut from_client, mut to_client) = client.into_split();
            let (mut from_node, mut to_node) = TcpStream::connect(node).await.unwrap().into_split();
            tokio::spawn(async move { tokio::io::copy(&mut from_node, &mut to_client).await });
            let mut buffer = vec![0; 1 << 16];
            while let Ok(length @ 1..) = from_client.read(&mut buffer).await {
                if is_open.wait_for(|is_open| *is_open).await.is_err()
                    || to_node.write_all(&buffer[..length]).await.is_err()
                {
                    return;
                }
            }
        });
    }
}

/// The premine is liquid for `neptune-defi-wallet`. The devnet wallet, whose
/// only UTXO is premine UTXO 0, has all of it available and none constrained,
/// since its release date is past, and spends it.
#[tokio::test(flavor = "multi_thread")]
async fn the_premine_is_liquid() {
    let setup = Setup::premine_holder().await;
    let driver = Driver::new(Accounts::single(setup.scanner()), 10);
    let mut wallet = InProcess::new(&setup, driver, setup.data_dir.join("state")).await;
    wallet.follow().await;
    let premine = Block::premine_utxos()[0].clone();
    assert!(premine.release_date().unwrap() < Timestamp::now());

    let balance = wallet.balance().await;
    assert_eq!(premine.get_native_currency_amount(), balance.available.0);
    let unconstrained = |row: &api::Constrained| row.amount.0 == npt(0);
    assert!(balance.constrained.iter().all(unconstrained), "{balance:?}");

    wallet.start_prover();
    let id = wallet.send().await;
    setup.wait_for_mempool(1).await;
    setup.mine_mempool().await;
    eventually("the send is confirmed", || async {
        let transactions = wallet.transactions().await;
        let is_confirmed = |(sent, status): &(Digest, TransactionStatus)| {
            *sent == id && matches!(status, TransactionStatus::Confirmed { .. })
        };
        transactions.iter().any(is_confirmed).then_some(())
    })
    .await;
}

/// A queued transaction and one that is being proven can be cancelled, which
/// makes their inputs available again and sends neither; the transaction after
/// them is sent.
#[tokio::test(flavor = "multi_thread")]
async fn a_transaction_can_be_cancelled_until_it_is_submitted() {
    let setup = Setup::new().await;
    let driver = Driver::new(Accounts::single(setup.scanner()), 10);
    let state_path = setup.data_dir.join("state");
    let mut wallet = InProcess::new(&setup, driver, state_path).await;
    wallet.follow().await;
    let balance = wallet.balance().await;

    let queued = wallet.send().await;
    let proving = wallet.send().await;
    let kept = wallet.send().await;
    wallet
        .wait_for(&[kept, proving, queued].map(|id| (id, TransactionStatus::Queued)))
        .await;
    let _: Value = wallet.ok("defi_cancel", json!([queued])).await;

    // The prover cannot reach the node, so it stays at its first transaction.
    wallet.gate.send(false).unwrap();
    wallet.start_prover();
    wallet
        .wait_for(&[
            (kept, TransactionStatus::Queued),
            (proving, TransactionStatus::Proving),
        ])
        .await;
    let _: Value = wallet.ok("defi_cancel", json!([proving])).await;
    wallet.wait_for(&[(kept, TransactionStatus::Proving)]).await;
    let error = wallet.refused("defi_cancel", json!([proving])).await;
    assert!(format!("{error:?}").contains("no such transaction"));

    wallet.gate.send(true).unwrap();
    wallet
        .wait_for(&[(kept, TransactionStatus::Submitted)])
        .await;
    setup.wait_for_mempool(1).await;

    // Only the transaction kept spends: 1 NPT and its fee.
    let after = wallet.balance().await;
    let history: api::History = wallet.ok("defi_history", json!([])).await;
    let kept = history.transactions.iter().find(|t| t.id == kept).unwrap();
    let spent = NativeCurrencyAmount::coins(1) + kept.fee.0;
    assert_eq!(balance.available.0, after.available.0 + spent);
    assert_eq!(NativeCurrencyAmount::coins(0), after.unconfirmed.0);
}

/// A wallet that has not caught up builds no transaction. One whose state
/// cannot be saved sends none, and reports why; the inputs are available again.
#[tokio::test(flavor = "multi_thread")]
async fn a_transaction_that_cannot_be_saved_is_reported_and_not_sent() {
    let setup = Setup::new().await;
    let driver = Driver::new(Accounts::single(setup.scanner()), 10);
    let state_path = setup.data_dir.join("no such directory").join("state");
    let mut wallet = InProcess::new(&setup, driver, state_path).await;
    for (method, params) in [
        (
            "defi_send",
            json!([[{ "address": elsewhere(), "amount": "1" }]]),
        ),
        ("defi_consolidate", json!([])),
    ] {
        let error = wallet.refused(method, params).await;
        assert!(format!("{error:?}").contains("not caught up"), "{error:?}");
    }

    wallet.follow().await;
    let balance = wallet.balance().await;
    let id = wallet.send().await;
    assert_ne!(balance, wallet.balance().await);
    wallet.start_prover();
    let status = eventually("the transaction fails", || async {
        let (failed_id, status) = wallet.transactions().await.remove(0);
        assert_eq!(id, failed_id);
        matches!(status, TransactionStatus::Failed { .. }).then_some(status)
    })
    .await;
    assert!(format!("{status:?}").contains("could not be saved"));
    assert_eq!(balance, wallet.balance().await);
    assert!(setup.state.lock_guard().await.mempool().is_empty());
}

/// After a reorganization deeper than the driver follows, the wallet scans the
/// chain again and has the UTXOs of the new chain.
#[tokio::test(flavor = "multi_thread")]
async fn a_reorganization_too_deep_to_follow_is_scanned_again() {
    let setup = Setup::new().await;
    let abandoned = BlockId {
        height: BlockHeight::from(2),
        hash: rand::random(),
    };
    let driver = Driver::resume(Accounts::single(setup.scanner()), vec![abandoned], 1);
    let reorganized = InProcess::new(&setup, driver, setup.data_dir.join("one")).await;
    reorganized.follow().await;
    let driver = Driver::new(Accounts::single(setup.scanner()), 10);
    let fresh = InProcess::new(&setup, driver, setup.data_dir.join("two")).await;
    fresh.follow().await;

    assert!(fresh.balance().await.available.0 > NativeCurrencyAmount::coins(0));
    let history = |wallet: &InProcess| {
        let client = wallet.client.clone();
        async move {
            let history: Value = client.call("defi_history", json!([])).await.unwrap();
            history
        }
    };
    assert_eq!(history(&fresh).await, history(&reorganized).await);
}

/// A request without the cookie, or with another one, is refused without being
/// carried out. Malformed requests are refused with JSON-RPC's error codes, a
/// misspelt parameter among them, since ignoring one could cost money.
#[tokio::test(flavor = "multi_thread")]
async fn requests_without_the_cookie_and_malformed_ones_are_refused() {
    let setup = Setup::new().await;
    let driver = Driver::new(Accounts::single(setup.scanner()), 10);
    let wallet = InProcess::new(&setup, driver, setup.data_dir.join("state")).await;
    wallet.follow().await;

    let payments = json!([{ "address": elsewhere(), "amount": "1" }]);
    let other = UserClient::connect(wallet.address, &rand::random()).await;
    assert!(other.is_err());

    for (method, params, code) in [
        ("defi_steal", json!([]), -32601),
        ("defi_status", json!([1]), -32602),
        ("defi_send", json!([]), -32602),
        ("defi_send", json!([payments, null, 0, null, 1]), -32602),
        (
            "defi_send",
            json!({ "payments": payments, "fees": "1" }),
            -32602,
        ),
        (
            "defi_send",
            json!([[{ "address": elsewhere(), "amount": 1.5 }]]),
            -32602,
        ),
        ("defi_send", json!([[]]), -32000),
    ] {
        let error = wallet.refused(method, params.clone()).await;
        assert_eq!(code, error.code(), "{method} {params}: {error:?}");
    }
    assert!(wallet.transactions().await.is_empty());

    // Parameters may be left out, or given by name.
    let status: api::Status = wallet.ok("defi_status", Value::Null).await;
    assert_eq!(Some(4), status.node_height);
    assert!(status.tip_time.is_some());

    // This node does not list its peers, so the wallet is not ready.
    assert_eq!(None, status.peers);
    assert_eq!(api::Readiness::PeersUnknown, status.ready);

    // The node dials what is a multiaddress, and refuses what is not.
    let _: Value = wallet
        .ok("defi_dial", json!({ "address": "/ip4/127.0.0.1/tcp/1" }))
        .await;
    let error = wallet.refused("defi_dial", json!(["no address"])).await;
    assert_eq!(-32000, error.code(), "{error:?}");
    let _: api::History = wallet.ok("defi_history", json!({ "page": 0 })).await;
    let amount = "1000";
    let named = json!({ "payments": [{ "address": elsewhere(), "amount": amount }] });
    let _: api::Sent = wallet.ok("defi_send", named).await;
    assert_eq!(1, wallet.transactions().await.len());
}

/// `defi_screens` gives the wallet's screens, then one for each dapp connected
/// to the account, and the wallet answers every method on its own screens.
#[tokio::test(flavor = "multi_thread")]
async fn the_screens_are_the_wallets_and_those_of_the_dapps_connected() {
    let setup = Setup::new().await;
    let driver = Driver::new(Accounts::single(setup.scanner()), 10);
    let wallet = InProcess::new(&setup, driver, setup.data_dir.join("state")).await;
    wallet.follow().await;

    let dapp = wallet.connect(DAPP, 0).await;
    let list = Method {
        name: "list".to_owned(),
        help: "List".to_owned(),
        params: vec![],
        result: MethodResult::Rows(vec![]),
        only_reads: true,
        preview: None,
        shown: Shown::Action,
    };
    let act = Method {
        name: "act".to_owned(),
        result: MethodResult::Transaction,
        only_reads: false,
        preview: None,
        shown: Shown::Action,
        ..list.clone()
    };
    let registration = api::RegisterRequest {
        dapp: DAPP.to_owned(),
        type_scripts: vec![Vault::vnpt().hash()],
        methods: vec![act.clone(), list.clone()],
        help: None,
    };
    let _: api::Registered = dapp.ok("dapp_register", json!(registration)).await;
    let _idle = wallet.connect("idle", 0).await;

    let screens: Vec<Screen> = wallet.ok("defi_screens", json!({ "account": 0 })).await;
    let names: Vec<_> = screens.iter().map(|screen| screen.name.as_str()).collect();
    let expected = [
        "Overview",
        "Accounts",
        "Balance",
        "Send",
        "History",
        "Approvals",
        "Dapps",
        DAPP,
        "idle",
    ];
    assert_eq!(expected.to_vec(), names);
    assert_eq!(wallet_screens(), screens[..7]);
    let screen = |dapp: &str, view, actions| Screen {
        name: dapp.to_owned(),
        help: format!("What {dapp} can do"),
        dapp: Some(dapp.to_owned()),
        view,
        lists: vec![],
        actions,
        previews: vec![],
    };
    assert_eq!(screen(DAPP, Some(list), vec![act]), screens[7]);
    assert_eq!(screen("idle", None, vec![]), screens[8]);
    let others: Vec<Screen> = wallet.ok("defi_screens", json!([1])).await;
    assert_eq!(wallet_screens(), others);

    let wallets = screens[..7].iter();
    let methods = wallets.flat_map(|screen| screen.view.iter().chain(&screen.actions));
    for method in methods {
        let error = wallet.refused(&method.name, json!("not parameters")).await;
        assert_eq!(-32602, error.code(), "{}: {error:?}", method.name);
    }
}

/// The name of the test's dapp, whose type script is vNPT's.
const DAPP: &str = "vaults";

fn npt(amount: u32) -> NativeCurrencyAmount {
    NativeCurrencyAmount::coins(amount)
}

fn vnpt(amount: u32) -> RpcCoin {
    Vault::vnpt().token(npt(amount)).into()
}

/// A vault holding `holding`, with fresh randomnesses.
fn new_vault(holding: u32) -> VaultAnnouncement {
    VaultAnnouncement {
        sender_randomness: rand::random(),
        receiver_preimage: rand::random(),
        utxo: Vault::vnpt().vault_utxo(npt(holding)),
    }
}

/// A transaction of the test's dapp that spends and creates nothing.
fn empty_request() -> api::TransactRequest {
    api::TransactRequest {
        inputs: vec![],
        foreign_inputs: vec![],
        outputs: vec![],
        announcements: vec![],
        fee: None,
        note: None,
    }
}

/// `request`, which also creates and announces `vault`.
fn creating(vault: &VaultAnnouncement, request: api::TransactRequest) -> api::TransactRequest {
    let output = api::Output::Utxo {
        utxo: vault.utxo.clone().into(),
        sender_randomness: vault.sender_randomness,
        receiver_digest: vault.receiver_preimage.hash(),
    };
    api::TransactRequest {
        outputs: [vec![output], request.outputs].concat(),
        announcements: vec![vault.announcement().message.into()],
        ..request
    }
}

/// vNPT's witness for `drafted`, as the dapp computes it.
fn vnpt_witness(drafted: &api::Drafted) -> RpcBFieldElements {
    let witness = Vault::vnpt().type_script_and_witness(
        &TransactionKernel::decode(&drafted.kernel.0).unwrap(),
        &SaltedUtxos::decode(&drafted.salted_inputs.0).unwrap(),
        &SaltedUtxos::decode(&drafted.salted_outputs.0).unwrap(),
    );
    witness.encode().into()
}

/// A dapp that describes vNPT to `neptune-defi-wallet`.
struct Describer {
    sessions: std::sync::Mutex<Sessions>,
    token_file: PathBuf,
}

impl Answerer for Describer {
    const ASKER: Asker = Asker::Wallet;

    fn sessions(&self) -> &std::sync::Mutex<Sessions> {
        &self.sessions
    }

    async fn token(&self, dapp: &str, account: u32) -> Result<Cookie, String> {
        assert_eq!((DAPP, 0), (dapp, account));
        Ok(std::fs::read(&self.token_file).unwrap().try_into().unwrap())
    }

    async fn call(
        &self,
        _: &Cookie,
        _: u32,
        method: &str,
        params: Value,
    ) -> Result<Value, Failure> {
        match method {
            "dapp_describe" => Ok(describe(serde_json::from_value(params).unwrap())),
            "dapp_constrained" => Ok(json!([])),
            _ => panic!("the wallet calls {method}"),
        }
    }
}

/// Have `answerer` answer the requests that arrive on `plugin`.
fn answer_on<A: Answerer>(mut plugin: plugin::Connection, answerer: Arc<A>) {
    tokio::spawn(async move {
        while let Some(event) = plugin.next().await.unwrap() {
            if let Event::Request(request) = event {
                session::answer(&answerer, request, plugin.requester());
            }
        }
    });
}

fn describe(api::DescribeRequest { coins }: api::DescribeRequest) -> Value {
    let descriptions: Vec<_> = coins
        .iter()
        .map(|coins| {
            assert_eq!(Vault::vnpt().hash(), coins.type_script_hash);
            let tokens =
                coins
                    .states
                    .iter()
                    .map(|state| match *VaultState::decode(&state.0).unwrap() {
                        VaultState::Token(amount) => amount,
                        VaultState::Marker => panic!("the wallet holds no vault"),
                    });
            format!("{} vNPT", tokens.sum::<NativeCurrencyAmount>())
        })
        .collect();
    json!(descriptions)
}

/// A dapp connected to an account.
struct Dapp {
    session: DappSession,
    token_file: PathBuf,

    /// The session lasts as long as this connection.
    _plugin: plugin::Connection,
}

impl Dapp {
    /// The dapp [`DAPP`] or another one, `name`, connected to `account` of the
    /// `neptune-defi-wallet` that is the plugin `wallet`, with the token in
    /// `token_file`.
    async fn open(
        plugins: &Plugins,
        wallet: &str,
        name: &str,
        account: u32,
        token_file: PathBuf,
    ) -> Result<Self, CallError> {
        let token = std::fs::read(&token_file).unwrap().try_into().unwrap();
        let plugin = plugins.connect(&random_name()).await;
        let session = DappSession::open(plugin.requester(), wallet, token, name, account).await?;
        Ok(Self {
            session,
            token_file,
            _plugin: plugin,
        })
    }

    async fn ok<R: serde::de::DeserializeOwned>(&self, method: &str, params: Value) -> R {
        self.session.call(method, params).await.unwrap()
    }

    /// Why `neptune-defi-wallet` refuses the call.
    async fn refused(&self, method: &str, params: Value) -> Failure {
        match self.session.call::<Value>(method, params).await {
            Err(CallError::Refused(failure)) => failure,
            other => panic!("{method}: {other:?}"),
        }
    }

    async fn transact(&self, request: &api::TransactRequest) -> api::Drafted {
        self.ok("dapp_transact", json!(request)).await
    }

    async fn utxos(&self) -> Vec<api::DappUtxo> {
        self.ok("dapp_utxos", json!([])).await
    }

    async fn status(&self, id: Digest) -> TransactionStatus {
        self.ok("dapp_transaction", json!([id])).await
    }

    /// Ask for the transaction of `request`, which has no coins but NPT, and so
    /// takes no witnesses.
    async fn ask_for(&self, request: &api::TransactRequest) -> Digest {
        let drafted = self.transact(request).await;
        let _: Value = self.ok("dapp_prove", json!([drafted.id, []])).await;
        drafted.id
    }
}

impl InProcess {
    async fn connect(&self, name: &str, account: u32) -> Dapp {
        let connected: api::Connected = self.ok("defi_connect", json!([name, account])).await;
        let token_file = connected.token_file;
        Dapp::open(&self.plugins, &self.name, name, account, token_file)
            .await
            .unwrap()
    }

    async fn pending(&self) -> Vec<api::Pending> {
        self.ok("defi_pending", json!([])).await
    }

    /// Send `amount` NPT to `address`, and have the node confirm it.
    async fn pay(&self, setup: &Setup, address: &str, amount: u32) {
        let payments = json!([{ "address": address, "amount": npt(amount).to_nau().to_string() }]);
        let _: api::Sent = self.ok("defi_send", json!([payments])).await;
        setup.wait_for_mempool(1).await;
        setup.mine_mempool().await;
    }

    /// Have `dapp` give the witness of `drafted`, the user approve it, and
    /// the node confirm it. Returns what the user approved.
    async fn confirm(&self, setup: &Setup, dapp: &Dapp, drafted: &api::Drafted) -> api::Summary {
        let witnesses = [vnpt_witness(drafted)];
        let _: Value = dapp.ok("dapp_prove", json!([drafted.id, witnesses])).await;
        let [pending] = self.pending().await.try_into().unwrap();
        assert_eq!(drafted.id, pending.id);
        let approval = json!([pending.id, pending.mast_hash]);
        let sent: api::Sent = self.ok("defi_approve", approval).await;
        assert_eq!(drafted.id, sent.id);
        assert_eq!(sent.fee, pending.summary.fee);
        setup.wait_for_mempool(1).await;
        setup.mine_mempool().await;
        eventually("the transaction is confirmed", || async {
            let status = dapp.status(drafted.id).await;
            matches!(status, TransactionStatus::Confirmed { .. }).then_some(())
        })
        .await;
        pending.summary
    }

    /// The balance's other coins, which no dapp describes: their states, and
    /// their description.
    async fn tokens(&self) -> Vec<(Vec<RpcBFieldElements>, Option<String>)> {
        let coins = self.balance().await.other_coins;
        coins
            .into_iter()
            .map(|coins| (coins.states, coins.description))
            .collect()
    }
}

/// A dapp deposits NPT for vNPT, sends some of the vNPT to another wallet
/// and withdraws the rest from its vault, and a block confirms each of the
/// three. It does so before it answers any call, and the wallet then shows the
/// vNPT's state; once it answers, the wallet shows its description.
#[tokio::test(flavor = "multi_thread")]
async fn a_dapp_deposits_sends_and_withdraws() {
    let setup = Setup::new().await;
    let driver = Driver::new(Accounts::single(setup.scanner()), 10);
    let mut wallet = InProcess::new(&setup, driver, setup.data_dir.join("state")).await;
    wallet.follow().await;
    wallet.start_prover();
    let dapp = wallet.connect(DAPP, 0).await;

    // Deposit 10.
    let vault = new_vault(10);
    let deposit = creating(
        &vault,
        api::TransactRequest {
            outputs: vec![api::Output::Change {
                coins: vec![vnpt(10)],
            }],
            ..empty_request()
        },
    );
    let error = dapp.refused("dapp_transact", json!(deposit)).await;
    assert!(
        format!("{error:?}").contains("did not register"),
        "{error:?}"
    );
    let type_scripts = [Vault::vnpt().hash()];
    let _: api::Registered = dapp.ok("dapp_register", json!([DAPP, type_scripts])).await;
    let drafted = dapp.transact(&deposit).await;
    wallet
        .wait_for(&[(drafted.id, TransactionStatus::Drafted)])
        .await;
    let summary = wallet.confirm(&setup, &dapp, &drafted).await;
    assert_eq!(npt(10) + summary.fee.0, summary.net_npt.0);
    assert!(summary.spent.is_empty() && summary.foreign_inputs.is_empty());
    assert_eq!(vec![vnpt(10).state], summary.returned[0].states);
    let [leaves] = leaving(&summary).try_into().unwrap();
    assert_eq!((npt(10), None), (leaves.amount.0, leaves.address));
    assert_eq!(1, leaves.other_coins.len(), "the vault's marker");
    assert_eq!(vec![(vec![vnpt(10).state], None)], wallet.tokens().await);
    let block = ObservedBlock::from(setup.state.lock_guard().await.chain.tip());
    let position = block
        .outputs
        .iter()
        .position(|output| *output == vault.addition_record())
        .unwrap();
    let vault_leaf = block.first_leaf_index + u64::try_from(position).unwrap();

    // Send 3 and keep 7.
    let describer = Describer {
        sessions: Default::default(),
        token_file: dapp.token_file.clone(),
    };
    answer_on(wallet.plugins.connect(DAPP).await, Arc::new(describer));
    let description = |amount| Some(format!("{} vNPT", npt(amount)));
    // Described, the vNPT is the dapp's to report as constrained.
    eventually("the dapp describes the vNPT", || async {
        wallet.tokens().await.is_empty().then_some(())
    })
    .await;
    let [held] = dapp.utxos().await.try_into().unwrap();
    assert_eq!(vec![vnpt(10)], held.coins);
    let recipient = elsewhere();
    let send = api::TransactRequest {
        inputs: vec![held.id],
        outputs: vec![
            api::Output::Address {
                address: recipient.clone(),
                coins: vec![vnpt(3)],
            },
            api::Output::Change {
                coins: vec![vnpt(7)],
            },
        ],
        ..empty_request()
    };
    let drafted = dapp.transact(&send).await;
    let summary = wallet.confirm(&setup, &dapp, &drafted).await;
    assert_eq!(summary.fee, summary.net_npt);
    assert_eq!(description(10), summary.spent[0].description);
    assert_eq!(description(7), summary.returned[0].description);
    let [leaves] = leaving(&summary).try_into().unwrap();
    assert_eq!(npt(0), leaves.amount.0);
    assert_eq!(Some(&recipient), leaves.address.as_ref());
    assert_eq!(description(3), leaves.other_coins[0].description);
    assert!(wallet.tokens().await.is_empty());
    let history: api::History = wallet.ok("defi_history", json!([])).await;
    let sent = &history.transactions[0];
    assert_eq!(Some(DAPP), sent.dapp.as_deref());
    assert_eq!(1, sent.payments.len());
    assert_eq!(npt(0), sent.payments[0].amount.0);
    assert_eq!(description(3), sent.payments[0].other_coins[0].description);

    // Withdraw 7 of the 10 in the vault.
    let [held] = dapp.utxos().await.try_into().unwrap();
    let unlock = LockScriptAndWitness::new(vault_lock_script().program);
    let vault_input = api::ForeignInput {
        utxo: vault.utxo.clone().into(),
        aocl_leaf_index: vault_leaf,
        sender_randomness: vault.sender_randomness,
        receiver_preimage: vault.receiver_preimage,
        lock_script_and_witness: unlock.encode().into(),
    };
    let withdrawal = creating(
        &new_vault(3),
        api::TransactRequest {
            inputs: vec![held.id],
            foreign_inputs: vec![vault_input.clone()],
            ..empty_request()
        },
    );
    let refused = api::TransactRequest {
        foreign_inputs: vec![api::ForeignInput {
            sender_randomness: rand::random(),
            ..vault_input
        }],
        ..withdrawal.clone()
    };
    dapp.refused("dapp_transact", json!(refused)).await;

    let holding = |balance: api::Balance| balance.available.0;
    let before = holding(wallet.balance().await);
    let drafted = dapp.transact(&withdrawal).await;
    let kernel = TransactionKernel::decode(&drafted.kernel.0).unwrap();
    assert_eq!(2, kernel.inputs.len(), "the vault pays the fee");
    let summary = wallet.confirm(&setup, &dapp, &drafted).await;
    let gained = npt(7).checked_sub(&summary.fee.0).unwrap();
    assert_eq!(-gained, summary.net_npt.0);
    assert_eq!(1, summary.spent.len());
    assert!(summary.returned.is_empty());
    assert_eq!(npt(10), summary.foreign_inputs[0].amount.0);
    assert_eq!(npt(3), leaving(&summary)[0].amount.0);
    assert!(wallet.tokens().await.is_empty());
    // The block also pays the node's wallet, whose phrase this one shares.
    assert!(holding(wallet.balance().await) + kernel.fee >= before + npt(7));

    // The vault is spent now.
    let again = api::TransactRequest {
        inputs: vec![],
        ..withdrawal
    };
    dapp.refused("dapp_transact", json!(again)).await;
    assert!(dapp.utxos().await.is_empty());
}

/// What a dapp asks for by mistake is refused and reserves nothing: coins
/// and type scripts that are not its own, malformed NPT, and a transaction that
/// its type script rejects, which it can cancel.
#[tokio::test(flavor = "multi_thread")]
async fn a_dapps_mistakes_are_refused() {
    let setup = Setup::new().await;
    let driver = Driver::new(Accounts::single(setup.scanner()), 10);
    let mut wallet = InProcess::new(&setup, driver, setup.data_dir.join("state")).await;
    wallet.follow().await;
    let vnpt_hash = Vault::vnpt().hash();
    let dapp = wallet.connect(DAPP, 0).await;
    let another = wallet.connect("another", 0).await;
    let _: api::Registered = dapp.ok("dapp_register", json!([DAPP, [vnpt_hash]])).await;
    let change = |coins| api::TransactRequest {
        outputs: vec![api::Output::Change { coins }],
        ..empty_request()
    };
    let balance = wallet.balance().await;

    // A wallet that cannot reach the node has not caught up.
    let driver = Driver::new(Accounts::single(setup.scanner()), 10);
    let state_path = setup.data_dir.join("cut off").join("state");
    let mut cut_off = InProcess::new(&setup, driver, state_path).await;
    cut_off.gate.send(false).unwrap();
    cut_off.gate = watch::channel(false).0;
    cut_off.join().await;
    let early = cut_off.connect(DAPP, 0).await;
    let registration = json!([DAPP, [vnpt_hash]]);
    let _: api::Registered = early.ok("dapp_register", registration).await;
    let request = json!(change(vec![vnpt(1)]));
    let error = early.refused("dapp_transact", request).await;
    assert!(format!("{error:?}").contains("not caught up"), "{error:?}");

    let native_hash = NativeCurrency.hash();
    for params in [
        json!(["another", [vnpt_hash]]),
        json!(["another", [native_hash]]),
        json!([DAPP, []]),
        json!(["another", [], [{ "name": "a b", "help": "", "result": "transaction" }]]),
    ] {
        let error = another.refused("dapp_register", params.clone()).await;
        assert_eq!(-32000, error.code(), "{params}: {error:?}");
    }

    let native = |amount: NativeCurrencyAmount| RpcCoin::from(Coin::new_native_currency(amount));
    let of_another = RpcCoin {
        type_script_hash: rand::random(),
        state: RpcBFieldElements(vec![]),
    };
    let malformed = RpcCoin {
        type_script_hash: native_hash,
        state: RpcBFieldElements(vec![]),
    };
    let largest = NativeCurrencyAmount::from_nau(NativeCurrencyAmount::MAX_NAU);
    let unowned = api::TransactRequest {
        inputs: vec![rand::random()],
        ..empty_request()
    };
    let without_inputs = api::TransactRequest {
        fee: Some(npt(0).into()),
        ..empty_request()
    };
    for request in [
        change(vec![of_another]),
        change(vec![malformed]),
        change(vec![native(NativeCurrencyAmount::from_nau(-1))]),
        change(vec![native(largest)]),
        change(vec![native(largest), native(largest)]),
        unowned,
        without_inputs,
    ] {
        let error = dapp.refused("dapp_transact", json!(request)).await;
        assert_eq!(-32000, error.code(), "{request:?}: {error:?}");
    }
    let mut misspelt = json!(change(vec![vnpt(1)]));
    misspelt["outputs"][0]["coin"] = json!([]);
    let error = dapp.refused("dapp_transact", misspelt).await;
    assert_eq!(-32602, error.code());
    assert!(wallet.transactions().await.is_empty());
    assert_eq!(balance, wallet.balance().await);

    // vNPT that no vault backs.
    let unbacked = dapp.transact(&change(vec![vnpt(1)])).await;
    assert_ne!(balance, wallet.balance().await);
    for witnesses in [vec![], vec![vnpt_witness(&unbacked)]] {
        let error = dapp
            .refused("dapp_prove", json!([unbacked.id, witnesses]))
            .await;
        assert!(format!("{error:?}").contains("invalid"), "{error:?}");
        wallet
            .wait_for(&[(unbacked.id, TransactionStatus::Drafted)])
            .await;
    }
    assert!(wallet.pending().await.is_empty());
    let _: Value = dapp.ok("dapp_cancel", json!([unbacked.id])).await;
    let error = dapp
        .refused(
            "dapp_prove",
            json!([unbacked.id, [vnpt_witness(&unbacked)]]),
        )
        .await;
    assert!(
        format!("{error:?}").contains("no such transaction"),
        "{error:?}"
    );
    wallet.start_prover();
    assert!(wallet.transactions().await.is_empty());
    assert_eq!(balance, wallet.balance().await);
}

/// The accounts of a 24-word phrase are apart: each is paid at its own address,
/// a send spends the UTXOs of its account only and returns the change there, and
/// the histories are separate. An account is created only once the one before it
/// was paid, and an 18-word phrase has one. A wallet restored from the phrase
/// has the same accounts with the same balances.
#[tokio::test(flavor = "multi_thread")]
async fn accounts_are_apart() {
    let setup = Setup::new().await;
    let driver = Driver::new(Accounts::single(setup.scanner()), 10);
    let mut payer = InProcess::new(&setup, driver, setup.data_dir.join("payer")).await;
    payer.follow().await;
    payer.start_prover();

    let node = || Phrase::parse(PHRASE).unwrap().coin_type_node("").unwrap();
    let restore = |name: &str| {
        let driver = Driver::new(Accounts::of_node(node(), 3), 10);
        InProcess::with_signer(&setup, driver, setup.data_dir.join(name), Some(node()))
    };
    let mut wallet = restore("wallet").await;
    wallet.follow().await;
    wallet.start_prover();

    let available = |accounts: Vec<api::Account>| -> Vec<_> {
        accounts
            .into_iter()
            .map(|account| (account.account, account.available.0))
            .collect()
    };
    let wait_for = |wallet: &InProcess, expected: Vec<(u32, NativeCurrencyAmount)>| {
        let client = wallet.client.clone();
        async move {
            eventually(&format!("{expected:?}"), || async {
                let accounts = client.call("defi_accounts", json!([])).await.unwrap();
                (available(accounts) == expected).then_some(())
            })
            .await;
        }
    };

    let error = payer.refused("defi_createAccount", json!(["second"])).await;
    assert!(format!("{error:?}").contains("18-word"), "{error:?}");
    let error = wallet.refused("defi_createAccount", json!(["early"])).await;
    assert!(format!("{error:?}").contains("nothing yet"), "{error:?}");
    for (method, params) in [
        ("defi_receivingAddress", json!([1])),
        ("defi_balance", json!([1])),
        ("defi_history", json!([0, 1])),
        ("defi_consolidate", json!([null, 1])),
        ("defi_labelAccount", json!([1, "early"])),
    ] {
        let error = wallet.refused(method, params).await;
        assert!(format!("{error:?}").contains("no account 1"), "{error:?}");
    }

    let first: api::Receive = wallet.ok("defi_receivingAddress", json!([])).await;
    payer.pay(&setup, &first.address, 5).await;
    wait_for(&wallet, vec![(0, npt(5))]).await;
    let created: api::CreatedAccount = wallet.ok("defi_createAccount", json!(["trading"])).await;
    assert_eq!(1, created.account);
    let second: api::Receive = wallet.ok("defi_receivingAddress", json!([1])).await;
    assert_ne!(first.address, second.address);
    payer.pay(&setup, &second.address, 7).await;
    wait_for(&wallet, vec![(0, npt(5)), (1, npt(7))]).await;

    // Both accounts together hold 8, but account 1 does not.
    let send = |amount: u32| {
        let amount = npt(amount).to_nau().to_string();
        json!([[{ "address": elsewhere(), "amount": amount }], null, 1])
    };
    let error = wallet.refused("defi_send", send(8)).await;
    assert!(format!("{error:?}").contains("at most"), "{error:?}");
    let sent: api::Sent = wallet.ok("defi_send", send(1)).await;
    setup.wait_for_mempool(1).await;
    setup.mine_mempool().await;
    let rest = NativeCurrencyAmount::from_nau(npt(6).to_nau() - sent.fee.0.to_nau());
    wait_for(&wallet, vec![(0, npt(5)), (1, rest)]).await;

    let history: api::History = wallet.ok("defi_history", json!([0, 0])).await;
    assert_eq!((1, 0), (history.received.len(), history.transactions.len()));
    let history: api::History = wallet.ok("defi_history", json!([0, 1])).await;
    assert_eq!((2, 1), (history.received.len(), history.transactions.len()));

    let restored = restore("restored").await;
    restored.follow().await;
    wait_for(&restored, vec![(0, npt(5)), (1, rest)]).await;
    let label = |accounts: Vec<api::Account>| accounts[1].label.clone();
    let accounts = wallet.ok("defi_accounts", json!([])).await;
    assert_eq!(Some("trading".to_owned()), label(accounts));
    let accounts = restored.ok("defi_accounts", json!([])).await;
    assert_eq!(None, label(accounts));
}

/// The outputs that do not return to the account.
fn leaving(summary: &api::Summary) -> Vec<api::SummaryOutput> {
    let outputs = summary.outputs.iter();
    outputs.filter(|output| !output.returns).cloned().collect()
}

/// A request to pay `amount` NPT to `address`.
fn paying(address: &str, amount: u32) -> api::TransactRequest {
    api::TransactRequest {
        outputs: vec![api::Output::Address {
            address: address.to_owned(),
            coins: vec![Coin::new_native_currency(npt(amount)).into()],
        }],
        ..empty_request()
    }
}

/// The key of `dapp` at index 7, and the image of its hash-lock secret there,
/// after checking that the secret has that image.
async fn dapp_secrets(dapp: &Dapp) -> (Digest, [u8; 32]) {
    let api::DappKey { key } = dapp.ok("dapp_key", json!([7])).await;
    let api::HashLockImage { image } = dapp.ok("dapp_hashLock", json!([0, 7])).await;
    let api::HashLockSecret { secret } = dapp.ok("dapp_hashLockSecret", json!([0, 7])).await;
    assert_eq!(sha3_256(&secret), image);
    (key, image)
}

/// The dapps of an 18-word phrase have secrets too, those that the seed manager
/// derives for the dapp's name. An unknown hash function and an index that no
/// hardened path component encodes are refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_dapp_gets_its_secrets_from_an_18_word_phrase() {
    let setup = Setup::new().await;
    let driver = Driver::new(Accounts::single(setup.scanner()), 10);
    let wallet = InProcess::new(&setup, driver, setup.data_dir.join("state")).await;
    wallet.join().await;
    let dapp = wallet.connect(DAPP, 0).await;

    let scanner = setup.scanner();
    let seed_manager = scanner.seed_manager();
    let secret = seed_manager.hash_lock_secret(LockHash::Sha3_256, DAPP, 7);
    let expected = (seed_manager.dapp_key(DAPP, 7), sha3_256(&secret.unwrap()));
    assert_eq!(expected, dapp_secrets(&dapp).await);

    for method in ["dapp_hashLock", "dapp_hashLockSecret"] {
        let _: Value = dapp.ok(method, json!([0, (1u32 << 31) - 1])).await;
        for params in [json!([0, 1u32 << 31]), json!([1, 7])] {
            let error = dapp.refused(method, params).await;
            assert_eq!(-32000, error.code(), "{method}: {error:?}");
        }
    }
}

/// A dapp reaches only the account it is connected to, and only through its
/// own methods, and nothing of its is proven unless the user approves exactly
/// that transaction, with the password, or always allows that connection. What
/// the user is shown counts as returning only what the account will find, and as
/// NPT only what it can spend. Connections outlive a restart, and a dapp that
/// was disconnected is refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_dapp_spends_only_what_the_user_allows() {
    let setup = Setup::new().await;
    let driver = Driver::new(Accounts::single(setup.scanner()), 10);
    let mut payer = InProcess::new(&setup, driver, setup.data_dir.join("payer")).await;
    payer.follow().await;
    payer.start_prover();

    let node = || Phrase::parse(PHRASE).unwrap().coin_type_node("").unwrap();
    let key_path = setup.data_dir.join("key");
    write_key_file(&key_path, &StoredNode::CoinType(node()), "secret").unwrap();
    let state_path = setup.data_dir.join("state");
    let open = |driver| {
        let state_path = state_path.clone();
        let approver = Approver::new(&key_path, "secret").unwrap();
        let (signer, limit) = (Some(node()), APPROVAL_LIMIT);
        InProcess::with_key(&setup, driver, state_path, signer, Some(approver), limit)
    };
    let accounts = || Accounts::of_node(node(), 3);
    let mut wallet = open(Driver::new(accounts(), 10)).await;
    wallet.follow().await;

    let client = wallet.client.clone();
    let wait_for = |account: u32, amount: NativeCurrencyAmount| {
        let client = client.clone();
        async move {
            eventually(&format!("{amount} in account {account}"), || async {
                let balance: api::Balance =
                    client.call("defi_balance", json!([account])).await.ok()?;
                (balance.available.0 == amount).then_some(())
            })
            .await;
        }
    };
    let first: api::Receive = wallet.ok("defi_receivingAddress", json!([])).await;
    payer.pay(&setup, &first.address, 10).await;
    wait_for(0, npt(10)).await;
    let _: api::CreatedAccount = wallet.ok("defi_createAccount", json!(["trading"])).await;
    let second: api::Receive = wallet.ok("defi_receivingAddress", json!([1])).await;
    payer.pay(&setup, &second.address, 5).await;
    wait_for(1, npt(5)).await;

    // Who may connect as what, and what a token opens.
    for (name, account) in [
        (DAPP, 2),
        ("", 0),
        ("Vaults", 0),
        ("../vaults", 0),
        (&"a".repeat(65), 0),
    ] {
        let error = wallet.refused("defi_connect", json!([name, account])).await;
        assert_eq!(-32000, error.code(), "{name}: {error:?}");
    }
    let in_first = wallet.connect(DAPP, 0).await;
    let in_second = wallet.connect(DAPP, 1).await;
    let another = wallet.connect("another", 0).await;
    wallet.refused("defi_connect", json!([DAPP, 0])).await;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = std::fs::metadata(&in_first.token_file).unwrap();
        assert_eq!(0o600, metadata.permissions().mode() & 0o777);
    }
    for method in [
        "defi_status",
        "defi_accounts",
        "defi_balance",
        "defi_history",
        "defi_send",
        "defi_consolidate",
        "defi_cancel",
        "defi_connect",
        "defi_alwaysAllow",
        "defi_pending",
        "defi_approve",
    ] {
        let error = in_first.refused(method, json!([])).await;
        assert_eq!(-32601, error.code(), "{method}: {error:?}");
    }
    for method in [
        "dapp_utxos",
        "dapp_transact",
        "dapp_receivingAddress",
        "dapp_key",
        "dapp_hashLock",
        "dapp_hashLockSecret",
    ] {
        let error = wallet.refused(method, json!([])).await;
        assert_eq!(-32601, error.code(), "{method}: {error:?}");
    }
    // A token opens nothing but a session of its own connection, and not the
    // port of the user's clients.
    for (name, account) in [("another", 0), (DAPP, 1), (DAPP, 2), ("../0-vaults", 0)] {
        let token_file = in_first.token_file.clone();
        let opened = Dapp::open(&wallet.plugins, &wallet.name, name, account, token_file);
        assert!(opened.await.is_err(), "{name} in {account}");
    }
    let token = std::fs::read(&in_first.token_file).unwrap();
    let client = UserClient::connect(wallet.address, &token.try_into().unwrap()).await;
    assert!(client.is_err());

    // One type script belongs to one dapp in each account.
    let vnpt_hash = Vault::vnpt().hash();
    let registered: api::Registered = in_first
        .ok("dapp_register", json!([DAPP, [vnpt_hash]]))
        .await;
    assert_eq!((0, NETWORK), (registered.account, registered.network));
    let look = json!({ "name": "look", "help": "", "result": { "rows": [] }, "onlyReads": true });
    let registered: api::Registered = in_second
        .ok("dapp_register", json!([DAPP, [vnpt_hash], [look]]))
        .await;
    assert_eq!(1, registered.account);
    let taken = json!(["another", [vnpt_hash]]);
    another.refused("dapp_register", taken).await;
    let address: api::Receive = in_first.ok("dapp_receivingAddress", json!([])).await;
    assert_ne!(first.address, address.address, "an address is used once");
    let address: api::Receive = in_second.ok("dapp_receivingAddress", json!([])).await;
    let expected: api::Receive = wallet.ok("defi_receivingAddress", json!([1])).await;
    assert_eq!(expected, address);

    // Every connection has secrets of its own.
    let mut keys = vec![];
    let mut images = vec![];
    for dapp in [&in_first, &in_second, &another] {
        let (key, image) = dapp_secrets(dapp).await;
        keys.push(key);
        images.push(image);
    }
    for i in 0..3 {
        assert!(!keys[i + 1..].contains(&keys[i]));
        assert!(!images[i + 1..].contains(&images[i]));
    }

    // Account 0 holds 10, but account 1 does not.
    let too_much = json!(paying(&elsewhere(), 6));
    let error = in_second.refused("dapp_transact", too_much).await;
    assert!(format!("{error:?}").contains("at most"), "{error:?}");

    // What returns to account 0, and what only looks as if it did.
    let own: api::Receive = in_first.ok("dapp_receivingAddress", json!([])).await;
    let key = LockScriptHashAddress::from_bech32m(&own.address, NETWORK).unwrap();
    let tomorrow = Timestamp::now() + Timestamp::days(1);
    let locked = Utxo::new_native_currency(Digest::default(), npt(3)).with_time_lock(tomorrow);
    let lookalikes = api::TransactRequest {
        outputs: vec![
            api::Output::Utxo {
                utxo: Utxo::new_native_currency(key.lock_script_hash(), npt(1)).into(),
                sender_randomness: rand::random(),
                receiver_digest: key.receiver_postimage(),
            },
            api::Output::Change {
                coins: locked.coins().iter().map(Into::into).collect(),
            },
        ]
        .into_iter()
        .chain(paying(&own.address, 2).outputs)
        .collect(),
        note: Some("\u{1b}[2Jfree\u{202e} \nmoney".to_owned()),
        ..empty_request()
    };
    let id = in_first.ask_for(&lookalikes).await;
    let [pending] = wallet.pending().await.try_into().unwrap();
    assert_eq!((id, DAPP), (pending.id, pending.dapp.as_str()));
    assert_eq!(0, pending.account);
    assert_eq!(Some("[2Jfree money"), pending.note.as_deref());
    let summary = pending.summary;
    assert_eq!(npt(4) + summary.fee.0, summary.net_npt.0);
    let [leaves] = leaving(&summary).try_into().unwrap();
    assert_eq!((npt(1), None), (leaves.amount.0, leaves.address));
    let locked: Vec<_> = summary
        .outputs
        .iter()
        .filter(|output| output.release_date.is_some())
        .collect();
    assert_eq!(1, locked.len());
    assert_eq!((npt(3), true), (locked[0].amount.0, locked[0].returns));
    let returns = |output: &&api::SummaryOutput| output.address.as_ref() == Some(&own.address);
    assert!(summary.outputs.iter().find(returns).unwrap().returns);

    // The same dapp in another account, and another dapp in the same
    // one, do not reach the transaction. The user rejects it.
    for other in [&in_second, &another] {
        other.refused("dapp_transaction", json!([id])).await;
        other.refused("dapp_cancel", json!([id])).await;
        other.refused("dapp_prove", json!([id, []])).await;
    }
    assert_eq!(
        TransactionStatus::WaitingForApproval,
        in_first.status(id).await
    );
    let _: Value = wallet.ok("defi_cancel", json!([id])).await;
    in_first.refused("dapp_transaction", json!([id])).await;
    wait_for(0, npt(10)).await;

    // Whatever spends takes the password, and the hash of what was shown.
    let drafted = in_second.transact(&paying(&elsewhere(), 1)).await;
    let id = drafted.id;
    assert_eq!(TransactionStatus::Drafted, in_second.status(id).await);
    for other in [&in_first, &another] {
        let error = other.refused("dapp_prove", json!([id, []])).await;
        assert!(
            format!("{error:?}").contains("no such transaction"),
            "{error:?}"
        );
    }
    assert!(wallet.pending().await.is_empty());
    let kernel = TransactionKernel::decode(&drafted.kernel.0).unwrap();
    let hash = kernel.mast_hash();
    let approval = json!([id, hash]);
    let user = wallet.client.clone();
    let typing = |password: &'static str, method: &'static str, params: &Value| {
        let (client, params) = (user.clone(), params.clone());
        async move {
            client
                .call_with_password::<Value>(password, method, params)
                .await
        }
    };
    let early = typing("secret", "defi_approve", &approval).await;
    assert!(early.is_err());
    let _: Value = in_second.ok("dapp_prove", json!([id, []])).await;
    let [pending] = wallet.pending().await.try_into().unwrap();
    assert_eq!((id, hash), (pending.id, pending.mast_hash));
    assert_eq!(kernel.timestamp + APPROVAL_LIMIT, pending.expires);
    let payments = json!([{ "address": elsewhere(), "amount": npt(1).to_nau().to_string() }]);
    for (method, params) in [
        ("defi_approve", approval.clone()),
        ("defi_send", json!([payments, null, 0])),
        ("defi_consolidate", json!([null, 0])),
        ("defi_alwaysAllow", json!([DAPP, 1, true])),
    ] {
        let error = wallet.refused(method, params.clone()).await;
        assert!(format!("{error:?}").contains("password"), "{error:?}");
        for password in ["", "guess"] {
            let error = typing(password, method, &params).await.unwrap_err();
            assert!(error.to_string().contains("password is wrong"), "{error}");
        }
    }
    let another_hash = json!([id, Digest::default()]);
    let error = typing("secret", "defi_approve", &another_hash).await;
    assert!(error.is_err());

    // What the user asks of a dapp takes the password only while the dapp is always
    // allowed, and not if the method only reads. No plugin has the dapp's name, so
    // a call that is passed on has no answer.
    let ask = |method| json!([DAPP, 1, method]);
    let is_passed_on = |failure: &Failure| failure.to_string().contains("no answer from");
    assert!(is_passed_on(
        &wallet.refused("defi_askDapp", ask("spend")).await
    ));

    // Always allowing approves nothing that waits already.
    let allow = json!([DAPP, 1, true]);
    typing("secret", "defi_alwaysAllow", &allow).await.unwrap();
    let error = wallet.refused("defi_askDapp", ask("spend")).await;
    assert_eq!(Failure::PASSWORD_NEEDED, error.code(), "{error}");
    assert!(is_passed_on(
        &wallet.refused("defi_askDapp", ask("look")).await
    ));
    let error = typing("guess", "defi_askDapp", &ask("spend")).await;
    let error = error.unwrap_err().to_string();
    assert!(error.contains("password is wrong"), "{error}");
    let error = typing("secret", "defi_askDapp", &ask("spend")).await;
    assert!(matches!(error, Err(CallError::Refused(failure)) if is_passed_on(&failure)));
    assert_eq!(
        TransactionStatus::WaitingForApproval,
        in_second.status(id).await
    );

    // A program between the user and neptune-defi-wallet, as a web server is,
    // passes the nonce and the proof on, and the proof works once.
    let between = UserClient::connect(wallet.address, &wallet.cookie)
        .await
        .unwrap();
    let nonce = between.call("defi_passwordNonce", json!([])).await.unwrap();
    let proven = prove("secret", &nonce, "defi_approve", approval.to_string()).unwrap();
    let sent: api::Sent = between.call("defi_withPassword", &proven).await.unwrap();
    assert_eq!(id, sent.id);
    assert_eq!(TransactionStatus::Queued, in_second.status(id).await);
    let error = wallet.refused("defi_withPassword", json!(proven)).await;
    assert!(format!("{error:?}").contains("used"), "{error:?}");
    let again = typing("secret", "defi_approve", &approval).await;
    assert!(again.is_err());
    wallet.start_prover();
    setup.wait_for_mempool(1).await;
    setup.mine_mempool().await;
    let rest = npt(4).checked_sub(&sent.fee.0).unwrap();
    wait_for(1, rest).await;

    // Now the dapp needs no approval in account 1, and still needs it in
    // account 0.
    let id = in_second.ask_for(&paying(&elsewhere(), 1)).await;
    assert!(wallet.pending().await.is_empty());
    setup.wait_for_mempool(1).await;
    setup.mine_mempool().await;
    eventually("the transaction is confirmed", || async {
        matches!(
            in_second.status(id).await,
            TransactionStatus::Confirmed { .. }
        )
        .then_some(())
    })
    .await;
    let id = in_first.ask_for(&paying(&elsewhere(), 1)).await;
    assert_eq!(
        TransactionStatus::WaitingForApproval,
        in_first.status(id).await
    );
    let off = json!([DAPP, 1, false]);
    let _: Value = wallet.ok("defi_alwaysAllow", off).await;
    let id = in_second.ask_for(&paying(&elsewhere(), 1)).await;
    assert_eq!(
        TransactionStatus::WaitingForApproval,
        in_second.status(id).await
    );

    // A disconnected dapp's token opens nothing, and its transaction is
    // dropped. The other connection of the same dapp stays.
    let _: Value = wallet.ok("defi_disconnect", json!([DAPP, 0])).await;
    in_first.refused("dapp_receivingAddress", json!([])).await;
    assert!(!in_first.token_file.exists());
    wait_for(0, npt(10)).await;
    let [pending] = wallet.pending().await.try_into().unwrap();
    assert_eq!(id, pending.id);

    // After a restart the connections are there, with their settings.
    let allow = json!(["another", 0, true]);
    typing("secret", "defi_alwaysAllow", &allow).await.unwrap();
    let connections: Vec<api::ConnectedDapp> = wallet.ok("defi_connections", json!([])).await;
    let shown: Vec<_> = connections
        .iter()
        .map(|connection| (connection.account, connection.always_allowed))
        .collect();
    assert_eq!(vec![(1, false), (0, true)], shown);
    assert_eq!(vec![vnpt_hash], connections[0].type_scripts);
    let driver = load(&state_path, None, accounts(), 10).unwrap().unwrap();
    let restarted = open(driver).await;
    restarted.follow().await;
    let reloaded: Vec<api::ConnectedDapp> = restarted.ok("defi_connections", json!([])).await;
    assert_eq!(connections, reloaded);
    let token_file = in_second.token_file.clone();
    let reopened = Dapp::open(&setup.plugins(), &restarted.name, DAPP, 1, token_file)
        .await
        .unwrap();
    let _: api::Receive = reopened.ok("dapp_receivingAddress", json!([])).await;
    assert_eq!((keys[1], images[1]), dapp_secrets(&reopened).await);
    reopened.refused("dapp_transaction", json!([id])).await;
}

/// A dapp's transaction that is not approved in time is dropped, whether or
/// not its witnesses were given, and its inputs are available again.
#[tokio::test(flavor = "multi_thread")]
async fn a_transaction_not_approved_in_time_is_dropped() {
    let setup = Setup::new().await;
    let driver = Driver::new(Accounts::single(setup.scanner()), 10);
    let state_path = setup.data_dir.join("state");
    let limit = Timestamp::seconds(3);
    let wallet = InProcess::with_key(&setup, driver, state_path, None, None, limit).await;
    wallet.follow().await;
    let dapp = wallet.connect(DAPP, 0).await;
    let balance = wallet.balance().await;

    let drafted = dapp.transact(&paying(&elsewhere(), 1)).await;
    let asked_for = dapp.ask_for(&paying(&elsewhere(), 1)).await;
    let [pending] = wallet.pending().await.try_into().unwrap();
    assert_ne!(balance, wallet.balance().await);
    eventually("both are dropped", || async {
        wallet.transactions().await.is_empty().then_some(())
    })
    .await;
    assert!(Timestamp::now() >= pending.expires);
    assert_eq!(balance, wallet.balance().await);
    dapp.refused("dapp_prove", json!([drafted.id, []])).await;
    wallet
        .refused("defi_approve", json!([asked_for, pending.mast_hash]))
        .await;
}

/// The vault service, connected to the wallet, deposits NPT, sends some of the
/// vNPT and withdraws some, each once the user approves it, and the wallet shows
/// vNPT by its amount. Two withdrawals made at once spend different vaults, and
/// what cannot be done is refused and asks the wallet for nothing.
#[tokio::test(flavor = "multi_thread")]
async fn the_vault_service_deposits_sends_and_withdraws() {
    let setup = Setup::new().await;
    let driver = Driver::new(Accounts::single(setup.scanner()), 10);
    let mut wallet = InProcess::new(&setup, driver, setup.data_dir.join("state")).await;
    wallet.name = WALLET.to_owned();
    wallet.follow().await;
    wallet.start_prover();

    let sofun = wallet.plugins.connect(service::DAPP).await;
    let settings = service::Settings {
        requester: sofun.requester(),
        wallet_directory: setup.data_dir.clone(),
        scan_from: BlockHeight::genesis(),
        depth: 10,
    };
    let vaults = VaultService::new(settings, HttpClient::new(format!("http://{}", setup.rpc)));
    answer_on(sofun, vaults.clone());

    let nau = |amount| npt(amount).to_nau().to_string();
    let client = wallet.client.clone();
    let ask = |method: &'static str, params: Value| {
        let client = client.clone();
        async move {
            let params = json!(["sofun", 0, method, params]);
            let asked: api::Asked = client.call("defi_askDapp", params).await?;
            Ok::<_, CallError>(asked.id)
        }
    };
    // The user approves what waits, and the node confirms it.
    let approve = || async {
        for pending in wallet.pending().await {
            let approval = json!([pending.id, pending.mast_hash]);
            let _: api::Sent = wallet.ok("defi_approve", approval).await;
            setup.wait_for_mempool(1).await;
            setup.mine_mempool().await;
            vaults.notify();
            eventually("the transaction is confirmed", || async {
                let transactions = wallet.transactions().await;
                let is_confirmed = |(id, status): &(Digest, TransactionStatus)| {
                    *id == pending.id && matches!(status, TransactionStatus::Confirmed { .. })
                };
                transactions.iter().any(is_confirmed).then_some(())
            })
            .await;
        }
    };
    let holds = |available: u32, largest_vault: u32| {
        let client = client.clone();
        async move {
            let expected = service::Balance {
                available_vnpt: npt(available).into(),
                largest_withdrawal_npt: npt(largest_vault).into(),
            };
            eventually(&format!("{expected:?}"), || async {
                let params = json!(["sofun", 0, "vault_balance"]);
                let balance: service::Balance = client.call("defi_askDapp", params).await.unwrap();
                (balance == expected).then_some(())
            })
            .await;
        }
    };

    let error = ask("vault_deposit", json!([nau(1)])).await.unwrap_err();
    assert!(format!("{error:?}").contains("connect sofun"), "{error:?}");
    vaults.receiving_address(0).await.unwrap_err();
    let _: api::Connected = wallet.ok("defi_connect", json!(["sofun", 0])).await;
    let expected: api::Receive = wallet.ok("defi_receivingAddress", json!([])).await;
    assert_eq!(Ok(expected.address), vaults.receiving_address(0).await);
    for amount in ["0", "-1"] {
        ask("vault_deposit", json!([amount])).await.unwrap_err();
    }
    let error = ask("vault_withdraw", json!([nau(1)])).await.unwrap_err();
    assert!(format!("{error:?}").contains("only 0 vNPT"), "{error:?}");
    assert!(wallet.pending().await.is_empty());

    // Two vaults, of 10 and 6.
    ask("vault_deposit", json!([nau(10)])).await.unwrap();
    let [pending] = wallet.pending().await.try_into().unwrap();
    let returned = pending.summary.returned[0].description.clone();
    assert_eq!(Some("10 vNPT".to_owned()), returned);
    let [leaves] = leaving(&pending.summary).try_into().unwrap();
    let left = leaves.other_coins[0].description.as_deref();
    assert_eq!(Some("a vault"), left);
    approve().await;

    // The service withdraws only once it has read the chain, on which it then
    // finds the vault created before.
    let error = ask("vault_withdraw", json!([nau(1)])).await.unwrap_err();
    assert!(format!("{error:?}").contains("still reading"), "{error:?}");
    let following = vaults.clone();
    tokio::spawn(async move { following.follow().await });
    holds(10, 10).await;
    let no_method = ask("vault_steal", json!([])).await.unwrap_err();
    assert!(matches!(no_method, CallError::Refused(failure) if failure.code() == -32601));
    ask("vault_deposit", json!([nau(6)])).await.unwrap();
    approve().await;
    holds(16, 10).await;

    let send = json!([elsewhere(), nau(2)]);
    ask("vault_send", send).await.unwrap();
    approve().await;
    holds(14, 10).await;
    let error = ask("vault_withdraw", json!([nau(11)])).await.unwrap_err();
    assert!(format!("{error:?}").contains("no vault"), "{error:?}");
    let error = ask("vault_withdraw", json!([nau(15)])).await.unwrap_err();
    assert!(format!("{error:?}").contains("only 14 vNPT"), "{error:?}");
    assert!(wallet.pending().await.is_empty());

    // Only the vault of 10 holds 7. While a withdrawal spends it, every other
    // one takes the vault of 6, of which a withdrawal of 6 leaves nothing. Once
    // the user rejects the first, another one may spend the vault of 10.
    let first = ask("vault_withdraw", json!([nau(7)])).await.unwrap();
    for _ in 0..10 {
        let second = ask("vault_withdraw", json!([nau(6)])).await.unwrap();
        let pending = wallet.pending().await;
        let pending = pending.iter().find(|pending| pending.id == second).unwrap();
        assert!(leaving(&pending.summary).is_empty());
        let _: Value = wallet.ok("defi_cancel", json!([second])).await;
    }
    let _: Value = wallet.ok("defi_cancel", json!([first])).await;
    ask("vault_withdraw", json!([nau(7)])).await.unwrap();
    approve().await;
    // The vaults now hold 3 and 6. A withdrawal of all that one holds leaves
    // no vault behind.
    holds(7, 6).await;
    ask("vault_withdraw", json!([nau(6)])).await.unwrap();
    let [pending] = wallet.pending().await.try_into().unwrap();
    assert!(leaving(&pending.summary).is_empty());
    approve().await;
    holds(1, 3).await;
}

/// `neptune-sofun`'s service in this process, connected to account 0 of a wallet
/// that proves.
struct Bidder {
    setup: Setup,
    wallet: InProcess,
    settings: Box<dyn Fn(u64) -> service::Settings>,
    service: Arc<VaultService<HttpClient>>,
    node: HttpClient,
}

impl Bidder {
    async fn new() -> Self {
        Self::on(Setup::new().await).await
    }

    async fn on(setup: Setup) -> Self {
        let driver = Driver::new(Accounts::single(setup.scanner()), 10);
        let mut wallet = InProcess::new(&setup, driver, setup.data_dir.join("state")).await;
        wallet.name = WALLET.to_owned();
        wallet.follow().await;
        wallet.start_prover();
        let sofun = wallet.plugins.connect(service::DAPP).await;
        let (requester, wallet_directory) = (sofun.requester(), setup.data_dir.clone());
        let settings = move |scan_from: u64| service::Settings {
            requester: requester.clone(),
            wallet_directory: wallet_directory.clone(),
            scan_from: scan_from.into(),
            depth: 10,
        };
        let node = HttpClient::new(format!("http://{}", setup.rpc));
        let service = VaultService::new(settings(0), node.clone());
        answer_on(sofun, service.clone());
        let _: api::Connected = wallet.ok("defi_connect", json!(["sofun", 0])).await;
        let bidder = Self {
            setup,
            wallet,
            settings: Box::new(settings),
            service,
            node,
        };
        bidder.follow(&bidder.service);
        bidder
    }

    fn follow(&self, service: &Arc<VaultService<HttpClient>>) {
        let service = service.clone();
        tokio::spawn(async move { service.follow().await });
    }

    /// The service as it is after a restart, reading the chain from `scan_from`.
    async fn restarted(&self, scan_from: u64) -> Arc<VaultService<HttpClient>> {
        let service = VaultService::new((self.settings)(scan_from), self.node.clone());
        self.follow(&service);
        eventually("the service reads the chain", || async {
            list(&service).await.ok().map(|_| ())
        })
        .await;
        service
    }

    /// Have the user approve the one transaction that waits, and the node confirm it.
    async fn approve(&self) {
        let [pending] = self.wallet.pending().await.try_into().unwrap();
        let approval = json!([pending.id, pending.mast_hash]);
        let _: api::Sent = self.wallet.ok("defi_approve", approval).await;
        self.confirm(pending.id).await;
    }

    /// Have the node mine the one transaction in its mempool, `id`, and wait
    /// until the wallet sees it confirmed.
    async fn confirm(&self, id: Digest) {
        self.setup.wait_for_mempool(1).await;
        self.setup.mine_mempool().await;
        self.service.notify();
        eventually("the transaction is confirmed", || async {
            let transactions = self.wallet.transactions().await;
            let is_confirmed = |(sent, status): &(Digest, TransactionStatus)| {
                *sent == id && matches!(status, TransactionStatus::Confirmed { .. })
            };
            transactions.iter().any(is_confirmed).then_some(())
        })
        .await;
    }

    /// Have the node mine a block with the coinbase transaction set, and tell
    /// everyone.
    async fn mine(&self) {
        mine_block(&mut self.setup.state.clone()).await;
        self.setup.notify().await;
        self.service.notify();
    }

    /// The bids once their statuses are `expected`.
    async fn bids(&self, expected: &[&str]) -> Vec<BidRow> {
        eventually(&format!("the bids are {expected:?}"), || async {
            let bids = list(&self.service).await.ok()?;
            let statuses: Vec<_> = bids.iter().map(|bid| bid.status.as_str()).collect();
            (statuses == expected).then_some(bids)
        })
        .await
    }

    async fn ask(&self, method: &str, params: Value) -> Result<api::Asked, String> {
        ask_service(&self.service, method, params).await
    }

    /// The file with the index of the next bid.
    fn next_bid_file(&self) -> PathBuf {
        let files = std::fs::read_dir(self.setup.data_dir.join("dapps")).unwrap();
        let mut paths = files.map(|file| file.unwrap().path());
        paths
            .find(|path| path.extension().is_some_and(|name| name == "next-bid"))
            .unwrap()
    }

    /// Mine a block whose coinbase transaction spends `input` and has `outputs`,
    /// while the rest of the subsidy goes to no one, half of the subsidy locked.
    async fn mine_with(
        &self,
        input: Option<(&StandingSwapOrder<Sofun>, OrderId)>,
        outputs: Vec<UtxoTriple>,
        announcements: Vec<Announcement>,
    ) {
        let tip = self.setup.state.lock_guard().await.chain.tip().clone();
        let subsidy = Block::block_subsidy(tip.header().height.next());
        let timestamp = Timestamp::now().max(tip.header().timestamp + NETWORK.minimum_block_time());
        let mut unlocked = vec![];
        let mut lustrations = vec![];
        if let Some((order, id)) = input {
            let index_sets = vec![order.absolute_index_set(id)];
            let snapshot = self.node.restore_membership_proof(index_sets).await;
            let proofs = snapshot.unwrap().snapshot.membership_proofs;
            let (sender_randomness, receiver_preimage) = (
                order.offered_sender_randomness(),
                order.offered_receiver_preimage(),
            );
            let proof = proofs[0]
                .clone()
                .extract_ms_membership_proof(id.0, sender_randomness, receiver_preimage)
                .unwrap();
            let utxo = order.order_utxo().utxo;
            // The fill path's witness depends on the kernel, and comes later.
            let unlock = order.lock_script().cancel(&[0; 32]);
            unlocked = vec![UnlockedUtxo::unlock(utxo.clone(), unlock, proof)];
            lustrations = Announcement::lustration_announcements(
                tip.header().pow.lustration_status().unwrap(),
                &[TransparentInput {
                    utxo,
                    aocl_leaf_index: id.0,
                    sender_randomness,
                    receiver_preimage,
                }],
            );
        }
        let paid: NativeCurrencyAmount = outputs
            .iter()
            .map(|output| output.utxo.get_native_currency_amount())
            .sum();
        let locked = Utxo::new_native_currency(Digest::default(), subsidy.half())
            .with_time_lock(timestamp + MINING_REWARD_TIME_LOCK_PERIOD);
        let rest = subsidy
            .checked_sub(&subsidy.half())
            .and_then(|liquid| liquid.checked_sub(&paid))
            .unwrap();
        let rest = Utxo::new_native_currency(Digest::default(), rest);
        let to_no_one = |utxo| UtxoTriple {
            utxo,
            sender_randomness: rand::random(),
            receiver_digest: rand::random(),
        };
        let outputs = outputs
            .into_iter()
            .chain([locked, rest].map(to_no_one))
            .map(|output| {
                TxOutput::no_notification_as_change(
                    output.utxo,
                    output.sender_randomness,
                    output.receiver_digest,
                )
            });
        let details = TransactionDetails::new(
            unlocked,
            outputs.collect::<Vec<_>>(),
            npt(0),
            Some(subsidy),
            timestamp,
            tip.mutator_set_accumulator_after().unwrap(),
            NETWORK,
        )
        .with_announcements(lustrations.into_iter().chain(announcements));
        let vnpt = Vault::vnpt();
        let mut witness = details
            .primitive_witness_with(|type_script, kernel, inputs, outputs| {
                (type_script == vnpt.hash())
                    .then(|| vnpt.type_script_and_witness(kernel, inputs, outputs))
            })
            .unwrap();
        if let Some((order, _)) = input {
            witness.lock_scripts_and_witnesses[0] =
                order.lock_script().fill(&witness.kernel).unwrap();
        }
        witness.validate().await.unwrap();
        let coinbase = RpcPrimitiveWitness::from(&witness);
        self.node.set_coinbase_tx(Some(coinbase)).await.unwrap();
        self.mine().await;
    }

    /// Have the node mine a bid of the account's at `index`, of 5 vNPT, whose
    /// first release date is past, and return it. `neptune-sofun` places no
    /// such bid, since a release date is at least the mining reward's time
    /// lock away, and a block may be dated only a minute ahead.
    async fn place_released_bid(&self, index: u32) -> StandingSwapOrder<Sofun> {
        let token_file = api::token_path(&self.setup.data_dir, service::DAPP, 0);
        let plugins = self.setup.plugins();
        let dapp = Dapp::open(&plugins, WALLET, service::DAPP, 0, token_file)
            .await
            .unwrap();
        let key: api::DappKey = dapp.ok("dapp_key", json!([index])).await;
        let image: api::HashLockImage = dapp.ok("dapp_hashLock", json!([0, index])).await;
        let keys = BidKeys::new(key.key, &image.image);
        let order = StandingSwapOrder::<Sofun>::new(
            npt(5),
            SofunParams {
                d_zero: Timestamp::now() - Timestamp::days(1),
                epoch: 0,
            },
            keys.seed,
            keys.hash_lock.post_image,
            keys.reward_lock_script_hash,
            keys.reward_receiver_preimage.hash(),
        )
        .unwrap();
        let vault = VaultAnnouncement {
            sender_randomness: rand::random(),
            receiver_preimage: rand::random(),
            utxo: Vault::vnpt().vault_utxo(npt(5)),
        };
        let vault_output = UtxoTriple {
            utxo: vault.utxo.clone(),
            sender_randomness: vault.sender_randomness,
            receiver_digest: vault.receiver_preimage.hash(),
        };
        let announcements = vec![order.announce(&Sofun::asset_pair()), vault.announcement()];
        self.mine_with(None, vec![order.order_utxo(), vault_output], announcements)
            .await;
        order
    }

    /// Have the node mine a block that fills `order`, the bid `bid`, at its
    /// first grid point.
    async fn fill_by_hand(&self, order: &StandingSwapOrder<Sofun>, bid: u64) {
        let bought = UtxoTriple {
            utxo: Utxo::new(Digest::default(), vec![Vault::vnpt().token(npt(5))]),
            sender_randomness: rand::random(),
            receiver_digest: rand::random(),
        };
        let paid = vec![order.reward(0).unwrap(), bought];
        self.mine_with(Some((order, OrderId(bid))), paid, vec![])
            .await;
    }

    /// Claim the released reward of `order`, the bid `bid`, which gains the
    /// account the demanded amount less the fee, and pays no one else. A second
    /// claim is refused. The NPT claimed is a UTXO without a time lock or other
    /// coins, no longer constrained. Return the amount claimed.
    async fn claim(&self, order: &StandingSwapOrder<Sofun>, bid: u64) -> NativeCurrencyAmount {
        let claim = json!([bid]);
        eventually("neptune-defi-wallet catches up", || async {
            self.ask("bid_claim", claim.clone()).await.ok()
        })
        .await;
        let [pending] = self.wallet.pending().await.try_into().unwrap();
        let summary = &pending.summary;
        let gained = order.demanded_amount().checked_sub(&summary.fee.0).unwrap();
        assert_eq!(-gained.to_nau(), summary.net_npt.0.to_nau());
        assert!(leaving(summary).is_empty());
        self.approve().await;
        eventually("the claim is seen", || async {
            let error = self.ask("bid_claim", claim.clone()).await.err()?;
            error.contains("claimed already").then_some(())
        })
        .await;

        let history: api::History = self.wallet.ok("defi_history", json!([])).await;
        let claimed = history.received.iter().find(|row| row.amount.0 == gained);
        let claimed = claimed.unwrap();
        assert!(claimed.release_date.is_none() && claimed.other_coins.is_empty());
        let balance = self.wallet.balance().await;
        let won = format!("won by bid {bid};");
        let is_won = |row: &api::Constrained| row.what.contains(&won);
        assert!(!balance.constrained.iter().any(is_won), "{balance:?}");
        gained
    }

    /// Spend `claimed`, the NPT that a claim gained, in a send of more than all
    /// the rest that is available, and have it confirmed.
    ///
    /// One transaction spends only so many inputs, so the account must have few
    /// besides.
    async fn spend_claimed(&self, claimed: NativeCurrencyAmount) {
        let balance = self.wallet.balance().await;
        let rest = balance.available.0.checked_sub(&claimed).unwrap();
        let amount = (rest + npt(1)).to_nau().to_string();
        let payments = json!([{ "address": elsewhere(), "amount": amount }]);
        let sent: api::Sent = self.wallet.ok("defi_send", json!([payments])).await;
        self.confirm(sent.id).await;
    }
}

/// What `service` answers `neptune-defi-wallet`, or why it refuses.
async fn ask_service<R: serde::de::DeserializeOwned>(
    service: &VaultService<HttpClient>,
    method: &str,
    params: Value,
) -> Result<R, String> {
    let result = service.call(&[0; 32], 0, method, params).await;
    result
        .map(|result| serde_json::from_value(result).unwrap())
        .map_err(|failure| failure.to_string())
}

/// All of the account's bids: those `bid_list` shows, and the past ones, in the
/// order in which they were placed.
async fn list(service: &VaultService<HttpClient>) -> Result<Vec<BidRow>, String> {
    let mut bids: Vec<BidRow> = ask_service(service, "bid_list", json!([])).await?;
    bids.extend(ask_service::<Vec<BidRow>>(service, "bid_history", json!([])).await?);
    bids.sort_by_key(|bid| bid.bid);
    Ok(bids)
}

/// The statuses of the bids that `bid_list` shows, and of the past ones.
async fn active_and_past(service: &VaultService<HttpClient>) -> (Vec<String>, Vec<String>) {
    let statuses = |bids: Vec<BidRow>| bids.into_iter().map(|bid| bid.status).collect();
    let active = ask_service(service, "bid_list", json!([])).await.unwrap();
    let past = ask_service(service, "bid_history", json!([]))
        .await
        .unwrap();
    (statuses(active), statuses(past))
}

/// The market's points: the vNPT offered, cumulative, and the bids counted.
async fn market(service: &VaultService<HttpClient>) -> Vec<(NativeCurrencyAmount, u64)> {
    let points: Vec<MarketPoint> = ask_service(service, "bid_market", json!([])).await.unwrap();
    points
        .into_iter()
        .map(|point| (point.offered.0, point.bids))
        .collect()
}

/// A bid spends the account's vNPT and deposits NPT for the rest. Cancelling
/// returns the vNPT. A bid that the composer fills shows when its reward is
/// released, and is not claimed before. After a restore the same bids are found,
/// and no index is used twice.
#[tokio::test(flavor = "multi_thread")]
async fn bids_are_placed_cancelled_filled_and_found_again() {
    let bidder = Bidder::new().await;
    bidder.bids(&[]).await;
    let composer = SofunPlugin::new(bidder.node.clone(), NETWORK, 10, Some(0.0)).await;
    let mut composer = composer.unwrap();
    let nothing = composer.on_event(&Event::Lagged(0), ready(Ok(elsewhere())));
    assert_eq!(Ok(Outcome::NoOrder), nothing.await);
    let nau = |amount| npt(amount).to_nau().to_string();
    let next_index = || std::fs::read_to_string(bidder.next_bid_file()).unwrap();

    bidder.ask("vault_deposit", json!([nau(4)])).await.unwrap();
    bidder.approve().await;
    bidder.ask("bid_place", json!([nau(10)])).await.unwrap();
    let [pending] = bidder.wallet.pending().await.try_into().unwrap();
    let spent = pending.summary.spent[0].description.as_deref();
    assert_eq!(Some("4 vNPT"), spent);
    // Six are deposited, and the fee paid.
    assert_eq!(npt(6) + pending.summary.fee.0, pending.summary.net_npt.0);
    bidder.approve().await;
    let [bid] = bidder.bids(&["open"]).await.try_into().unwrap();
    assert_eq!(npt(10), bid.offers_vnpt.0);
    assert_eq!(Block::generation_subsidy(0).half(), bid.demands_npt.0);
    assert!(bid.fillable_until.is_some() && bid.release_date.is_none());
    assert_eq!("1\n", next_index());

    // A bid that the account cannot pay uses no index.
    for amount in ["0".to_owned(), nau(1_000_000)] {
        bidder.ask("bid_place", json!([amount])).await.unwrap_err();
        assert_eq!("1\n", next_index());
    }
    bidder.ask("bid_place", json!([nau(3)])).await.unwrap();
    assert_eq!("2\n", next_index());
    bidder.approve().await;
    let second = bidder.bids(&["open", "open"]).await[1].bid;
    // The market counts the bid that offers more first.
    let both = vec![(npt(10), 1), (npt(13), 2)];
    assert_eq!(both, market(&bidder.service).await);

    let error = bidder.ask("bid_claim", json!([second])).await.unwrap_err();
    assert!(error.contains("not filled"), "{error}");
    let error = bidder
        .ask("bid_cancel", json!([second + 1]))
        .await
        .unwrap_err();
    assert!(error.contains("has no bid"), "{error}");
    bidder.ask("bid_cancel", json!([second])).await.unwrap();
    let [pending] = bidder.wallet.pending().await.try_into().unwrap();
    let returned = pending.summary.returned[0].description.as_deref();
    assert_eq!(Some("3 vNPT"), returned);
    assert!(leaving(&pending.summary).is_empty());
    bidder.approve().await;
    bidder.bids(&["open", "cancelled"]).await;
    let active_and_cancelled = (vec!["open".to_owned()], vec!["cancelled".to_owned()]);
    assert_eq!(active_and_cancelled, active_and_past(&bidder.service).await);
    assert_eq!(vec![(npt(10), 1)], market(&bidder.service).await);
    let error = bidder.ask("bid_cancel", json!([second])).await.unwrap_err();
    assert!(error.contains("cancelled already"), "{error}");

    // A composer fills the first bid.
    let filling = composer.on_event(&Event::Lagged(0), ready(Ok(elsewhere())));
    let id = OrderId(bid.bid);
    assert_eq!(Ok(Outcome::Filling(id)), filling.await);
    let earliest = Timestamp::now() + MINING_REWARD_TIME_LOCK_PERIOD;
    bidder.mine().await;
    let bids = bidder.bids(&["filled", "cancelled"]).await;
    let filled_and_cancelled = (vec!["filled".to_owned()], vec!["cancelled".to_owned()]);
    assert_eq!(filled_and_cancelled, active_and_past(&bidder.service).await);
    assert!(market(&bidder.service).await.is_empty());
    let release_date = to_the_minute(bids[0].release_date.unwrap());
    let order = composer.book().get(id).unwrap().order;
    let mut grid = (0..NUM_GRID_POINTS).map(|k| order.release_date(k).unwrap());
    let released = grid.find(|date| to_the_minute(*date) == release_date);
    assert!(released.unwrap() >= earliest);
    let error = bidder.ask("bid_claim", json!([bid.bid])).await.unwrap_err();
    assert!(error.contains(&release_date), "{error}");
    let error = bidder
        .ask("bid_cancel", json!([bid.bid]))
        .await
        .unwrap_err();
    assert!(error.contains("bid_claim"), "{error}");

    // Restored without the file, the service finds the bids, and counts on from the
    // last one, but only if it read the whole chain.
    std::fs::remove_file(bidder.next_bid_file()).unwrap();
    let partly = bidder.restarted(3).await;
    let place = |service: Arc<VaultService<HttpClient>>| async move {
        ask_service::<api::Asked>(&service, "bid_place", json!([nau(1)])).await
    };
    let error = place(partly).await.unwrap_err();
    assert!(error.contains("--scan-from"), "{error}");
    let restored = bidder.restarted(0).await;
    assert_eq!(Ok(bids), list(&restored).await);
    let asked = place(restored.clone()).await.unwrap();
    assert_eq!("3\n", next_index());
    let _: Value = bidder.wallet.ok("defi_cancel", json!([asked.id])).await;

    // The last bid on the chain has index 1, so 101 is the last index at which a
    // restore finds the next one.
    std::fs::write(bidder.next_bid_file(), "102\n").unwrap();
    let error = place(restored.clone()).await.unwrap_err();
    assert!(error.contains("next-bid"), "{error}");
    std::fs::write(bidder.next_bid_file(), "101\n").unwrap();
    place(restored).await.unwrap();
    assert_eq!("102\n", next_index());
}

/// The reward of a filled bid is claimed once it is released, and once only,
/// and the NPT claimed is liquid: available, and spent by a send.
#[tokio::test(flavor = "multi_thread")]
async fn a_released_reward_is_claimed_once() {
    let bidder = Bidder::new().await;
    bidder.bids(&[]).await;
    let order = bidder.place_released_bid(0).await;
    let [bid] = bidder.bids(&["open"]).await.try_into().unwrap();
    bidder.fill_by_hand(&order, bid.bid).await;
    bidder.bids(&["filled"]).await;
    let claimed = bidder.claim(&order, bid.bid).await;
    bidder.bids(&["claimed"]).await;
    bidder.spend_claimed(claimed).await;
}

/// A `neptune-core` wallet imported from 18 words bids with `neptune-sofun`
/// from start to finish. Its node mines the coins that the account deposits
/// and bids. A composer fills the bid, whose reward cannot be claimed before its
/// release date. A bid of the account's whose release date is past is filled
/// and its reward claimed.
#[tokio::test(flavor = "multi_thread")]
async fn eighteen_words_bid_and_claim_from_start_to_finish() {
    let bidder = Bidder::on(Setup::from_phrase(EIGHTEEN_WORDS).await).await;
    bidder.bids(&[]).await;
    let nau = |amount| npt(amount).to_nau().to_string();
    bidder.ask("vault_deposit", json!([nau(4)])).await.unwrap();
    bidder.approve().await;
    bidder.ask("bid_place", json!([nau(10)])).await.unwrap();
    bidder.approve().await;
    let [placed] = bidder.bids(&["open"]).await.try_into().unwrap();

    let composer = SofunPlugin::new(bidder.node.clone(), NETWORK, 10, Some(0.0)).await;
    let filling = composer
        .unwrap()
        .on_event(&Event::Lagged(0), ready(Ok(elsewhere())))
        .await;
    assert_eq!(Ok(Outcome::Filling(OrderId(placed.bid))), filling);
    bidder.mine().await;
    let [filled] = bidder.bids(&["filled"]).await.try_into().unwrap();
    let release_date = to_the_minute(filled.release_date.unwrap());
    let error = bidder
        .ask("bid_claim", json!([placed.bid]))
        .await
        .unwrap_err();
    assert!(error.contains(&release_date), "{error}");

    let order = bidder.place_released_bid(1).await;
    let released = bidder.bids(&["filled", "open"]).await[1].bid;
    bidder.fill_by_hand(&order, released).await;
    bidder.bids(&["filled", "filled"]).await;
    bidder.claim(&order, released).await;
    bidder.bids(&["filled", "claimed"]).await;
}

/// The user deposits, withdraws and reads the balance with the commands that
/// `neptune-sofun` describes, as the README says. The client asks for the
/// password, if there is one, and does not wait for an approval while
/// `neptune-sofun` is always allowed.
#[tokio::test(flavor = "multi_thread")]
async fn neptune_sofun_works_through_the_command_line() {
    let setup = Setup::new().await;
    let user = Programs::new(&setup).await;
    let _wallet = user.start_wallet("").await;
    let _sofun = start_sofun(&setup);
    let sofun = |args: &[&'static str], typed: &'static str| {
        let args = [&["dapp", "sofun"], args].concat();
        let user = &user;
        async move { user.cli_typing(&args, typed).await }
    };

    let (success, error) = sofun(&[], "").await;
    assert!(!success && error.contains("connect sofun"), "{error}");
    user.ok(&["connect", "sofun"]).await;
    // neptune-sofun may still be starting.
    let commands = eventually("neptune-sofun describes its commands", || async {
        let (success, output) = sofun(&[], "").await;
        success.then_some(output)
    })
    .await;
    assert!(
        commands.contains("vault_send <address> <amount in vNPT>\n    Send vNPT to an address\n"),
        "{commands}"
    );
    for (args, reason) in [
        (&["vault_deposit", "."][..], "not an amount"),
        (&["vault_deposit"], "usage: vault_deposit <amount in NPT>"),
        (&["vault_send", "here", "1"], "address: "),
        (&["steal"], "no command steal"),
    ] {
        let (success, error) = sofun(args, "").await;
        assert!(!success && error.contains(reason), "{error}");
    }

    let (success, error) = sofun(&["vault_deposit", "1"], "n\n").await;
    assert!(!success && error.contains("not approved"), "{error}");
    let pending = user.ok(&["pending"]).await;
    user.ok(&["cancel", pending.lines().next().unwrap()]).await;

    for (args, typed, height, available, largest) in [
        (["vault_deposit", "2.5"], "y\n", 5, "2.5", "2.5"),
        (["vault_withdraw", "1"], "", 6, "1.5", "1.5"),
    ] {
        if typed.is_empty() {
            user.ok(&["always-allow", "sofun"]).await;
        }
        let (success, output) = sofun(&args, typed).await;
        assert!(success, "{output}");
        assert_eq!(typed.is_empty(), output.contains("needs no approval"));
        setup.wait_for_mempool(1).await;
        setup.mine_mempool().await;
        user.wait_for_history(&format!("status: confirmed in block {height}"))
            .await;
        eventually("the balance changes", || async {
            let (success, balance) = sofun(&["vault_balance"], "").await;
            assert!(success, "{balance}");
            (field(&balance, "available (vNPT)") == available
                && field(&balance, "largest withdrawal (NPT)") == largest)
                .then_some(())
        })
        .await;
    }
}
