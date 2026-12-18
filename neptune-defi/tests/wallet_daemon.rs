//! The wallet's daemon and its command-line client, against a RegTest node and
//! a stand-in for `neptune-defi` that welcomes the wallet and sends it the
//! notifications the test chooses.

use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Output;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use axum::http::HeaderMap;
use axum::Json;
use neptune_cash::api::export::GlobalStateLock;
use neptune_consensus::proof_abstractions::tasm::program::TritonProgram;
use neptune_consensus::transaction::lock_script::LockScriptAndWitness;
use neptune_consensus::transaction::primitive_witness::SaltedUtxos;
use neptune_consensus::transaction::transaction_kernel::TransactionKernel;
use neptune_consensus::transaction::utxo::Coin;
use neptune_consensus::type_scripts::native_currency::NativeCurrency;
use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;
use neptune_defi::chain::BlockId;
use neptune_defi::chain::ObservedBlock;
use neptune_defi::cookie;
use neptune_defi::driver::Driver;
use neptune_defi::plugin;
use neptune_defi::plugin::Kind;
use neptune_defi::plugin::Notification;
use neptune_defi::plugin::ToPlugin;
use neptune_defi::plugin::Welcome;
use neptune_defi::vault::vault_lock_script;
use neptune_defi::vault::Vault;
use neptune_defi::vault::VaultAnnouncement;
use neptune_defi::vault::VaultState;
use neptune_defi::wallet::api;
use neptune_defi::wallet::api::TransactionStatus;
use neptune_defi::wallet::daemon::Job;
use neptune_defi::wallet::daemon::Settings;
use neptune_defi::wallet::daemon::Wallet;
use neptune_defi::wallet::keys::CoinTypeNode;
use neptune_defi::wallet::keys::Phrase;
use neptune_defi::wallet::keys::SeedManager;
use neptune_defi::wallet::scan::Scanner;
use neptune_defi::wallet::state::Accounts;
use neptune_primitives::block_height::BlockHeight;
use neptune_primitives::data_directory::DataDirectory;
use neptune_rpc_api::api::client::transport::Transport;
use neptune_rpc_api::model::common::RpcBFieldElements;
use neptune_rpc_api::model::json::JsonError;
use neptune_rpc_api::model::wallet::transaction::RpcCoin;
use neptune_rpc_client::http::HttpClient;
use neptune_wallet::address::generation_address::GenerationSpendingKey;
use serde_json::json;
use serde_json::Value;
use tasm_lib::prelude::Digest;
use tasm_lib::triton_vm::prelude::BFieldCodec;
use tokio::io::AsyncBufReadExt;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::io::BufReader;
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
use common::NETWORK;

mod common;

const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon \
    abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
    abandon abandon abandon abandon abandon art";

const PATIENCE: Duration = Duration::from_secs(60);

/// A RegTest node of four blocks, and the stand-in for `neptune-defi`.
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
        let (_, mut state) = start_node().await;
        for _ in 0..4 {
            mine_block(&mut state).await;
        }
        let (data_dir, rpc) = {
            let guard = state.lock_guard().await;
            let cli = guard.cli();
            (cli.data_dir.clone().unwrap(), cli.listen_rpc.unwrap())
        };
        let data_directory = DataDirectory::get(Some(data_dir.clone()), NETWORK).unwrap();
        cookie::write(&plugin::cookie_path(&data_directory)).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let defi = listener.local_addr().unwrap();
        let (notifications, _) = broadcast::channel(100);
        tokio::spawn(serve_plugins(listener, rpc, notifications.clone()));
        Self {
            state,
            data_directory,
            data_dir,
            rpc,
            defi,
            notifications,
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

/// Welcome every plugin, and send it the notifications.
async fn serve_plugins(
    listener: TcpListener,
    rpc: SocketAddr,
    notifications: broadcast::Sender<Notification>,
) {
    loop {
        let (stream, _) = listener.accept().await.unwrap();
        let mut notifications = notifications.subscribe();
        tokio::spawn(async move {
            let (read, mut write) = stream.into_split();
            let mut hello = String::new();
            BufReader::new(read).read_line(&mut hello).await.unwrap();
            let mut message = ToPlugin::Welcome(Welcome {
                protocol: plugin::PROTOCOL_VERSION,
                rpc,
            });
            loop {
                let line = serde_json::to_string(&message).unwrap() + "\n";
                if write.write_all(line.as_bytes()).await.is_err() {
                    return;
                }
                message = ToPlugin::Notification(notifications.recv().await.unwrap());
            }
        });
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
    assert_ne!("0 NPT", field(&balance, "time-locked"));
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
        (vec!["--", &address, "-1"], "more than 0"),
    ] {
        let error = user.refused(&[&["send"], &arguments[..]].concat()).await;
        assert!(error.contains(reason), "{arguments:?}: {error}");
    }
    assert_eq!(balance, user.ok(&["balance"]).await);

    let sent = user.ok(&["send", &address, "1.5", "--fee", "0.25"]).await;
    let sent_id = field(&sent, "id");
    assert_eq!("0.25 NPT", field(&sent, "fee"));
    user.wait_for_history("status: submitted").await;
    assert_ne!("0 NPT", field(&user.ok(&["balance"]).await, "unconfirmed"));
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

    let consolidated = user.ok(&["consolidate"]).await;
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
}

/// An imported 24-word phrase gives the wallet an account of its own, whose
/// files open only with the passphrase. It is imported only if the passphrase
/// is typed twice alike, and never over another one.
#[tokio::test(flavor = "multi_thread")]
async fn an_imported_phrase_is_opened_by_its_passphrase() {
    let setup = Setup::new().await;
    let user = Programs::new(&setup).await;
    let import = ["--import-phrase"];

    for (input, reason) in [
        (format!("{PHRASE}\none\nother\n"), "passphrases differ"),
        (format!("abandon {PHRASE}\n\n\n"), "24 words"),
    ] {
        let (success, error) = user.run_wallet(&import, &input).await;
        assert!(!success && error.contains(reason), "{error}");
    }
    let typed = format!("{PHRASE}\nsecret\nsecret\n");
    let (success, output) = user.run_wallet(&import, &typed).await;
    assert!(success, "{output}");
    let (success, error) = user.run_wallet(&import, &typed).await;
    assert!(!success && error.contains("already"), "{error}");

    let (success, error) = user.run_wallet(&[], "guess\n").await;
    assert!(!success && error.contains("passphrase"), "{error}");

    let _wallet = user.start_wallet("secret\n").await;
    let address = user.ok(&["receive"]).await;
    assert!(address.starts_with("nolsa"), "{address}");
    assert_eq!("0 NPT", field(&user.ok(&["balance"]).await, "available"));
    user.ok(&["label-account", "savings"]).await;
    assert_eq!("0 (savings): 0 NPT\n", user.ok(&["accounts"]).await);
    user.refused(&["create-account", "trading"]).await;
    user.refused(&["balance", "--account", "1"]).await;
    let error = user.refused(&["send", address.trim(), "1"]).await;
    assert!(error.contains("at most 0"), "{error}");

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
    client: HttpClient,
    address: SocketAddr,
    gate: watch::Sender<bool>,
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
        };
        let (wallet, jobs) = Wallet::new(settings, node, driver);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = wallet.clone();
        tokio::spawn(async move { server.serve(listener, "token").await });
        Self {
            wallet,
            jobs: Some(jobs),
            client: HttpClient::with_bearer_token(format!("http://{address}"), "token"),
            address,
            gate,
        }
    }

    /// Follow the chain, and wait until the wallet has caught up.
    async fn follow(&self, setup: &Setup) {
        let cookie_path = plugin::cookie_path(&setup.data_directory);
        let mut connection = plugin::connect(setup.defi, &cookie_path, "test", vec![Kind::Block])
            .await
            .unwrap();
        let wallet = self.wallet.clone();
        tokio::spawn(async move { wallet.follow(&mut connection).await });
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
        let result = self.client.call(method, params).await.unwrap();
        serde_json::from_value(result).unwrap()
    }

    async fn refused(&self, method: &str, params: Value) -> JsonError {
        self.client.call(method, params).await.unwrap_err()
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

/// Forward what arrives on `listener` to `node`, while the gate is open.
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

/// A queued transaction and one that is being proven can be cancelled, which
/// makes their inputs available again and sends neither; the transaction after
/// them is sent.
#[tokio::test(flavor = "multi_thread")]
async fn a_transaction_can_be_cancelled_until_it_is_submitted() {
    let setup = Setup::new().await;
    let driver = Driver::new(Accounts::single(setup.scanner()), 10);
    let state_path = setup.data_dir.join("state");
    let mut wallet = InProcess::new(&setup, driver, state_path).await;
    wallet.follow(&setup).await;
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

    let after = wallet.balance().await;
    let sum = |balance: &api::Balance| balance.available.0 + balance.unconfirmed.0;
    assert_eq!(sum(&balance), sum(&after));
    assert!(after.available.0 > NativeCurrencyAmount::coins(0));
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

    wallet.follow(&setup).await;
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
    reorganized.follow(&setup).await;
    let driver = Driver::new(Accounts::single(setup.scanner()), 10);
    let fresh = InProcess::new(&setup, driver, setup.data_dir.join("two")).await;
    fresh.follow(&setup).await;

    assert!(fresh.balance().await.available.0 > NativeCurrencyAmount::coins(0));
    let history = |wallet: &InProcess| {
        let client = wallet.client.clone();
        async move { client.call("defi_history", json!([])).await.unwrap() }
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
    wallet.follow(&setup).await;

    let url = format!("http://{}", wallet.address);
    let payments = json!([{ "address": elsewhere(), "amount": "1" }]);
    for client in [
        HttpClient::new(url.clone()),
        HttpClient::with_bearer_token(url.clone(), "other"),
        HttpClient::with_bearer_token(url.clone(), ""),
    ] {
        let error = client.call("defi_send", json!([payments])).await;
        assert!(
            matches!(&error, Err(JsonError::HttpError { message }) if message.contains("401")),
            "{error:?}"
        );
    }

    for (method, params, code) in [
        ("defi_steal", json!([]), -32601),
        ("defi_status", json!([1]), -32602),
        ("defi_send", json!([]), -32602),
        ("defi_send", json!([payments, null, 0, 1]), -32602),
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
    let _: api::History = wallet.ok("defi_history", json!({ "page": 0 })).await;
    let amount = "1000";
    let named = json!({ "payments": [{ "address": elsewhere(), "amount": amount }] });
    let _: api::Sent = wallet.ok("defi_send", named).await;
    assert_eq!(1, wallet.transactions().await.len());
}

/// The name of the test's contract, whose type script is vNPT's.
const CONTRACT: &str = "vaults";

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

/// A transaction of the test's contract that spends and creates nothing.
fn empty_request() -> api::TransactRequest {
    api::TransactRequest {
        contract: CONTRACT.to_owned(),
        inputs: vec![],
        foreign_inputs: vec![],
        outputs: vec![],
        announcements: vec![],
        fee: None,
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

/// vNPT's witness for `drafted`, as the contract computes it.
fn vnpt_witness(drafted: &api::Drafted) -> RpcBFieldElements {
    let witness = Vault::vnpt().type_script_and_witness(
        &TransactionKernel::decode(&drafted.kernel.0).unwrap(),
        &SaltedUtxos::decode(&drafted.salted_inputs.0).unwrap(),
        &SaltedUtxos::decode(&drafted.salted_outputs.0).unwrap(),
    );
    witness.encode().into()
}

/// A contract's server, which describes vNPT to whoever has its token.
async fn describe(headers: HeaderMap, Json(request): Json<Value>) -> Json<Value> {
    assert_eq!("Bearer contract-token", headers["authorization"]);
    assert_eq!("contract_describe", request["method"]);
    let coins: Vec<api::OtherCoins> =
        serde_json::from_value(request["params"]["coins"].clone()).unwrap();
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
    Json(json!({ "jsonrpc": "2.0", "id": request["id"], "result": descriptions }))
}

impl InProcess {
    async fn transact(&self, request: &api::TransactRequest) -> api::Drafted {
        self.ok("defi_transact", json!(request)).await
    }

    async fn utxos(&self) -> Vec<api::ContractUtxo> {
        self.ok("defi_utxos", json!([CONTRACT])).await
    }

    /// Have the wallet prove `drafted`, and the node confirm it.
    async fn confirm(&self, setup: &Setup, drafted: &api::Drafted) {
        let witnesses = [vnpt_witness(drafted)];
        let sent: api::Sent = self.ok("defi_prove", json!([drafted.id, witnesses])).await;
        assert_eq!(drafted.id, sent.id);
        setup.wait_for_mempool(1).await;
        setup.mine_mempool().await;
        eventually("the transaction is confirmed", || async {
            let (_, status) = self
                .transactions()
                .await
                .into_iter()
                .find(|(id, _)| *id == drafted.id)
                .unwrap();
            matches!(status, TransactionStatus::Confirmed { .. }).then_some(())
        })
        .await;
    }

    /// The balance's other coins: their states, and their description.
    async fn tokens(&self) -> Vec<(Vec<RpcBFieldElements>, Option<String>)> {
        let coins = self.balance().await.other_coins;
        coins
            .into_iter()
            .map(|coins| (coins.states, coins.description))
            .collect()
    }
}

/// A contract deposits NPT for vNPT, sends some of the vNPT to another wallet
/// and withdraws the rest from its vault, and a block confirms each of the
/// three. It does so before it runs a server, and the wallet then shows the
/// vNPT's state; once it runs one, the wallet shows the server's description.
#[tokio::test(flavor = "multi_thread")]
async fn a_contract_deposits_sends_and_withdraws() {
    let setup = Setup::new().await;
    let driver = Driver::new(Accounts::single(setup.scanner()), 10);
    let mut wallet = InProcess::new(&setup, driver, setup.data_dir.join("state")).await;
    wallet.follow(&setup).await;
    wallet.start_prover();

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
    let error = wallet.refused("defi_transact", json!(deposit)).await;
    assert!(format!("{error:?}").contains("not registered"), "{error:?}");
    let type_scripts = [Vault::vnpt().hash()];
    let _: Value = wallet
        .ok("defi_register", json!([CONTRACT, type_scripts]))
        .await;
    let drafted = wallet.transact(&deposit).await;
    wallet
        .wait_for(&[(drafted.id, TransactionStatus::Drafted)])
        .await;
    wallet.confirm(&setup, &drafted).await;
    assert_eq!(vec![(vec![vnpt(10).state], None)], wallet.tokens().await);
    let block = ObservedBlock::from(setup.state.lock_guard().await.chain.tip());
    let position = block
        .outputs
        .iter()
        .position(|output| *output == vault.addition_record())
        .unwrap();
    let vault_leaf = block.first_leaf_index + u64::try_from(position).unwrap();

    // Send 3 and keep 7.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = axum::Router::new().route("/", axum::routing::post(describe));
    tokio::spawn(async move { axum::serve(listener, app).await });
    let server = json!({ "port": port, "token": "contract-token" });
    let _: Value = wallet
        .ok("defi_register", json!([CONTRACT, type_scripts, server]))
        .await;
    let description = |amount| Some(format!("{} vNPT", npt(amount)));
    assert_eq!(description(10), wallet.tokens().await[0].1);
    let [held] = wallet.utxos().await.try_into().unwrap();
    assert_eq!(vec![vnpt(10)], held.coins);
    let send = api::TransactRequest {
        inputs: vec![held.id],
        outputs: vec![
            api::Output::Address {
                address: elsewhere(),
                coins: vec![vnpt(3)],
            },
            api::Output::Change {
                coins: vec![vnpt(7)],
            },
        ],
        ..empty_request()
    };
    let drafted = wallet.transact(&send).await;
    wallet.confirm(&setup, &drafted).await;
    assert_eq!(
        vec![(vec![vnpt(7).state], description(7))],
        wallet.tokens().await
    );
    let history: api::History = wallet.ok("defi_history", json!([])).await;
    let sent = &history.transactions[0];
    assert_eq!(Some(CONTRACT), sent.contract.as_deref());
    assert_eq!(1, sent.payments.len());
    assert_eq!(npt(0), sent.payments[0].amount.0);
    assert_eq!(description(3), sent.payments[0].other_coins[0].description);

    // Withdraw 7 of the 10 in the vault.
    let [held] = wallet.utxos().await.try_into().unwrap();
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
    wallet.refused("defi_transact", json!(refused)).await;

    let holding = |balance: api::Balance| balance.available.0;
    let before = holding(wallet.balance().await);
    let drafted = wallet.transact(&withdrawal).await;
    let kernel = TransactionKernel::decode(&drafted.kernel.0).unwrap();
    assert_eq!(2, kernel.inputs.len(), "the vault pays the fee");
    wallet.confirm(&setup, &drafted).await;
    assert!(wallet.tokens().await.is_empty());
    // The block also pays the node's wallet, whose phrase this one shares.
    assert!(holding(wallet.balance().await) + kernel.fee >= before + npt(7));

    // The vault is spent now.
    let again = api::TransactRequest {
        inputs: vec![],
        ..withdrawal
    };
    wallet.refused("defi_transact", json!(again)).await;
    assert!(wallet.utxos().await.is_empty());
}

/// What a contract asks for by mistake is refused and reserves nothing: coins
/// and type scripts that are not its own, malformed NPT, and a transaction that
/// its type script rejects, which it can cancel.
#[tokio::test(flavor = "multi_thread")]
async fn a_contracts_mistakes_are_refused() {
    let setup = Setup::new().await;
    let driver = Driver::new(Accounts::single(setup.scanner()), 10);
    let mut wallet = InProcess::new(&setup, driver, setup.data_dir.join("state")).await;
    let vnpt_hash = Vault::vnpt().hash();
    let _: Value = wallet
        .ok("defi_register", json!([CONTRACT, [vnpt_hash]]))
        .await;
    let change = |coins| api::TransactRequest {
        outputs: vec![api::Output::Change { coins }],
        ..empty_request()
    };
    let error = wallet
        .refused("defi_transact", json!(change(vec![vnpt(1)])))
        .await;
    assert!(format!("{error:?}").contains("not caught up"), "{error:?}");
    wallet.follow(&setup).await;
    let balance = wallet.balance().await;

    let native_hash = NativeCurrency.hash();
    for params in [
        json!(["another", [vnpt_hash]]),
        json!(["another", [native_hash]]),
        json!(["another", [], { "port": 1, "token": "a\nb" }]),
    ] {
        let error = wallet.refused("defi_register", params.clone()).await;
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
        let error = wallet.refused("defi_transact", json!(request)).await;
        assert_eq!(-32000, error.code(), "{request:?}: {error:?}");
    }
    let mut misspelt = json!(change(vec![vnpt(1)]));
    misspelt["outputs"][0]["coin"] = json!([]);
    let error = wallet.refused("defi_transact", misspelt).await;
    assert_eq!(-32602, error.code());
    assert!(wallet.transactions().await.is_empty());
    assert_eq!(balance, wallet.balance().await);

    // vNPT that no vault backs.
    let unbacked = wallet.transact(&change(vec![vnpt(1)])).await;
    assert_ne!(balance, wallet.balance().await);
    for witnesses in [vec![], vec![vnpt_witness(&unbacked)]] {
        let error = wallet
            .refused("defi_prove", json!([unbacked.id, witnesses]))
            .await;
        assert!(format!("{error:?}").contains("invalid"), "{error:?}");
        wallet
            .wait_for(&[(unbacked.id, TransactionStatus::Drafted)])
            .await;
    }
    let _: Value = wallet.ok("defi_cancel", json!([unbacked.id])).await;
    let error = wallet
        .refused(
            "defi_prove",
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
    payer.follow(&setup).await;
    payer.start_prover();

    let node = || Phrase::parse(PHRASE).unwrap().coin_type_node("").unwrap();
    let restore = |name: &str| {
        let driver = Driver::new(Accounts::of_node(node(), 3), 10);
        InProcess::with_signer(&setup, driver, setup.data_dir.join(name), Some(node()))
    };
    let mut wallet = restore("wallet").await;
    wallet.follow(&setup).await;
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
                (available(serde_json::from_value(accounts).unwrap()) == expected).then_some(())
            })
            .await;
        }
    };
    let pay = |address: String, amount: u32| {
        let payments = json!([{ "address": address, "amount": npt(amount).to_nau().to_string() }]);
        let client = payer.client.clone();
        let setup = &setup;
        async move {
            client.call("defi_send", json!([payments])).await.unwrap();
            setup.wait_for_mempool(1).await;
            setup.mine_mempool().await;
        }
    };

    let error = payer.refused("defi_createAccount", json!(["second"])).await;
    assert!(format!("{error:?}").contains("18-word"), "{error:?}");
    let error = wallet.refused("defi_createAccount", json!(["early"])).await;
    assert!(format!("{error:?}").contains("nothing yet"), "{error:?}");
    for (method, params) in [
        ("defi_receive", json!([1])),
        ("defi_balance", json!([1])),
        ("defi_history", json!([0, 1])),
        ("defi_consolidate", json!([null, 1])),
        ("defi_labelAccount", json!([1, "early"])),
    ] {
        let error = wallet.refused(method, params).await;
        assert!(format!("{error:?}").contains("no account 1"), "{error:?}");
    }

    let first: api::Receive = wallet.ok("defi_receive", json!([])).await;
    pay(first.address.clone(), 5).await;
    wait_for(&wallet, vec![(0, npt(5))]).await;
    let created: api::CreatedAccount = wallet.ok("defi_createAccount", json!(["trading"])).await;
    assert_eq!(1, created.account);
    let second: api::Receive = wallet.ok("defi_receive", json!([1])).await;
    assert_ne!(first.address, second.address);
    pay(second.address, 7).await;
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
    restored.follow(&setup).await;
    wait_for(&restored, vec![(0, npt(5)), (1, rest)]).await;
    let label = |accounts: Vec<api::Account>| accounts[1].label.clone();
    let accounts = wallet.ok("defi_accounts", json!([])).await;
    assert_eq!(Some("trading".to_owned()), label(accounts));
    let accounts = restored.ok("defi_accounts", json!([])).await;
    assert_eq!(None, label(accounts));
}
