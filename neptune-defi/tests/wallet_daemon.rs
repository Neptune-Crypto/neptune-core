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
use neptune_consensus::transaction::utxo::Utxo;
use neptune_consensus::type_scripts::native_currency::NativeCurrency;
use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;
use neptune_defi::chain::BlockId;
use neptune_defi::chain::ObservedBlock;
use neptune_defi::cookie;
use neptune_defi::driver::Driver;
use neptune_defi::plugin;
use neptune_defi::plugin::cookie_hex;
use neptune_defi::plugin::Kind;
use neptune_defi::plugin::Notification;
use neptune_defi::plugin::ToPlugin;
use neptune_defi::plugin::Welcome;
use neptune_defi::vault::service;
use neptune_defi::vault::service::VaultService;
use neptune_defi::vault::vault_lock_script;
use neptune_defi::vault::Vault;
use neptune_defi::vault::VaultAnnouncement;
use neptune_defi::vault::VaultState;
use neptune_defi::wallet::address::LockScriptHashAddress;
use neptune_defi::wallet::api;
use neptune_defi::wallet::api::TransactionStatus;
use neptune_defi::wallet::daemon::Job;
use neptune_defi::wallet::daemon::Settings;
use neptune_defi::wallet::daemon::Wallet;
use neptune_defi::wallet::daemon::APPROVAL_LIMIT;
use neptune_defi::wallet::keys::write_key_file;
use neptune_defi::wallet::keys::CoinTypeNode;
use neptune_defi::wallet::keys::Phrase;
use neptune_defi::wallet::keys::SeedManager;
use neptune_defi::wallet::keys::StoredNode;
use neptune_defi::wallet::scan::Scanner;
use neptune_defi::wallet::state::load;
use neptune_defi::wallet::state::Accounts;
use neptune_primitives::block_height::BlockHeight;
use neptune_primitives::data_directory::DataDirectory;
use neptune_primitives::mast_hash::MastHash;
use neptune_primitives::timestamp::Timestamp;
use neptune_rpc_api::api::client::transport::Transport;
use neptune_rpc_api::model::common::RpcBFieldElements;
use neptune_rpc_api::model::json::JsonError;
use neptune_rpc_api::model::wallet::transaction::RpcCoin;
use neptune_rpc_client::http::HttpClient;
use neptune_wallet::address::generation_address::GenerationSpendingKey;
use num_traits::CheckedSub;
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

    /// Run the client, type `input`, and return whether it succeeded and what it
    /// said.
    async fn cli_typing(&self, args: &[&str], input: &str) -> (bool, String) {
        let mut child = self
            .command(env!("CARGO_BIN_EXE_neptune-defi-wallet-cli"))
            .args(args)
            .spawn()
            .unwrap();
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

    // A contract's transaction, which the user approves.
    let token_file = user.ok(&["connect", CONTRACT]).await;
    let token = cookie_hex(&std::fs::read(token_file.trim()).unwrap());
    let contract = Contract {
        client: HttpClient::with_bearer_token(format!("http://127.0.0.1:{}", user.port), &token),
        token_file: token_file.trim().into(),
    };
    let request = api::TransactRequest {
        note: Some("for a test".to_owned()),
        ..paying(&elsewhere(), 1)
    };
    let id = contract.ask_for(&request).await;
    let pending = user.ok(&["pending"]).await;
    assert!(pending.starts_with(&id.to_hex()), "{pending}");
    assert_eq!(CONTRACT, field(&pending, "by"));
    assert_eq!("for a test", field(&pending, "the contract says"));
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
    for (typed, reason) in [
        ("", "passphrase"),
        ("guess\n", "passphrase"),
        ("secret\n", "at most 0"),
    ] {
        let send = ["send", address.trim(), "1"];
        let (success, error) = user.cli_typing(&send, typed).await;
        assert!(!success && error.contains(reason), "{error}");
    }

    let token_file = user.ok(&["connect", CONTRACT]).await;
    assert_eq!(32, std::fs::read(token_file.trim()).unwrap().len());
    let always_allow = ["always-allow", CONTRACT];
    let (success, error) = user.cli_typing(&always_allow, "guess\n").await;
    assert!(!success && error.contains("passphrase"), "{error}");
    assert_eq!("vaults in account 0\n", user.ok(&["connections"]).await);
    let (success, output) = user.cli_typing(&always_allow, "secret\n").await;
    assert!(success, "{output}");
    assert_eq!(
        "vaults in account 0, always allowed\n",
        user.ok(&["connections"]).await
    );
    user.ok(&["always-allow", CONTRACT, "--off"]).await;
    assert_eq!("vaults in account 0\n", user.ok(&["connections"]).await);
    user.ok(&["disconnect", CONTRACT]).await;
    assert_eq!("", user.ok(&["connections"]).await);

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
        Self::with_key(setup, driver, state_path, signer, None, APPROVAL_LIMIT).await
    }

    async fn with_key(
        setup: &Setup,
        driver: Driver<Accounts>,
        state_path: PathBuf,
        signer: Option<CoinTypeNode>,
        encrypted_key: Option<PathBuf>,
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
            encrypted_key,
            approval_limit,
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

/// A contract connected to the account `account`.
struct Contract {
    client: HttpClient,
    token_file: PathBuf,
}

impl Contract {
    async fn ok<R: serde::de::DeserializeOwned>(&self, method: &str, params: Value) -> R {
        let result = self.client.call(method, params).await.unwrap();
        serde_json::from_value(result).unwrap()
    }

    async fn refused(&self, method: &str, params: Value) -> JsonError {
        self.client.call(method, params).await.unwrap_err()
    }

    async fn transact(&self, request: &api::TransactRequest) -> api::Drafted {
        self.ok("contract_transact", json!(request)).await
    }

    async fn utxos(&self) -> Vec<api::ContractUtxo> {
        self.ok("contract_utxos", json!([])).await
    }

    async fn status(&self, id: Digest) -> TransactionStatus {
        self.ok("contract_transaction", json!([id])).await
    }

    /// Ask for the transaction of `request`, which has no coins but NPT, and so
    /// takes no witnesses.
    async fn ask_for(&self, request: &api::TransactRequest) -> Digest {
        let drafted = self.transact(request).await;
        let _: Value = self.ok("contract_prove", json!([drafted.id, []])).await;
        drafted.id
    }
}

impl InProcess {
    async fn connect(&self, name: &str, account: u32) -> Contract {
        let connected: api::Connected = self.ok("defi_connect", json!([name, account])).await;
        let token_file = connected.token_file;
        let token = cookie_hex(&std::fs::read(&token_file).unwrap());
        Contract {
            client: HttpClient::with_bearer_token(format!("http://{}", self.address), &token),
            token_file,
        }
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

    /// Have `contract` give the witness of `drafted`, the user approve it, and
    /// the node confirm it. Returns what the user approved.
    async fn confirm(
        &self,
        setup: &Setup,
        contract: &Contract,
        drafted: &api::Drafted,
    ) -> api::Summary {
        let witnesses = [vnpt_witness(drafted)];
        let _: Value = contract
            .ok("contract_prove", json!([drafted.id, witnesses]))
            .await;
        let [pending] = self.pending().await.try_into().unwrap();
        assert_eq!(drafted.id, pending.id);
        let approval = json!([pending.id, pending.mast_hash]);
        let sent: api::Sent = self.ok("defi_approve", approval).await;
        assert_eq!(drafted.id, sent.id);
        assert_eq!(sent.fee, pending.summary.fee);
        setup.wait_for_mempool(1).await;
        setup.mine_mempool().await;
        eventually("the transaction is confirmed", || async {
            let status = contract.status(drafted.id).await;
            matches!(status, TransactionStatus::Confirmed { .. }).then_some(())
        })
        .await;
        pending.summary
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
    let contract = wallet.connect(CONTRACT, 0).await;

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
    let error = contract.refused("contract_transact", json!(deposit)).await;
    assert!(
        format!("{error:?}").contains("did not register"),
        "{error:?}"
    );
    let type_scripts = [Vault::vnpt().hash()];
    let _: api::Registered = contract
        .ok("contract_register", json!([CONTRACT, type_scripts]))
        .await;
    let drafted = contract.transact(&deposit).await;
    wallet
        .wait_for(&[(drafted.id, TransactionStatus::Drafted)])
        .await;
    let summary = wallet.confirm(&setup, &contract, &drafted).await;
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
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = axum::Router::new().route("/", axum::routing::post(describe));
    tokio::spawn(async move { axum::serve(listener, app).await });
    let server = json!({ "port": port, "token": "contract-token" });
    let _: api::Registered = contract
        .ok("contract_register", json!([CONTRACT, type_scripts, server]))
        .await;
    let description = |amount| Some(format!("{} vNPT", npt(amount)));
    assert_eq!(description(10), wallet.tokens().await[0].1);
    let [held] = contract.utxos().await.try_into().unwrap();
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
    let drafted = contract.transact(&send).await;
    let summary = wallet.confirm(&setup, &contract, &drafted).await;
    assert_eq!(summary.fee, summary.net_npt);
    assert_eq!(description(10), summary.spent[0].description);
    assert_eq!(description(7), summary.returned[0].description);
    let [leaves] = leaving(&summary).try_into().unwrap();
    assert_eq!(npt(0), leaves.amount.0);
    assert_eq!(Some(&recipient), leaves.address.as_ref());
    assert_eq!(description(3), leaves.other_coins[0].description);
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
    let [held] = contract.utxos().await.try_into().unwrap();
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
    contract.refused("contract_transact", json!(refused)).await;

    let holding = |balance: api::Balance| balance.available.0;
    let before = holding(wallet.balance().await);
    let drafted = contract.transact(&withdrawal).await;
    let kernel = TransactionKernel::decode(&drafted.kernel.0).unwrap();
    assert_eq!(2, kernel.inputs.len(), "the vault pays the fee");
    let summary = wallet.confirm(&setup, &contract, &drafted).await;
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
    contract.refused("contract_transact", json!(again)).await;
    assert!(contract.utxos().await.is_empty());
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
    let contract = wallet.connect(CONTRACT, 0).await;
    let another = wallet.connect("another", 0).await;
    let _: api::Registered = contract
        .ok("contract_register", json!([CONTRACT, [vnpt_hash]]))
        .await;
    let change = |coins| api::TransactRequest {
        outputs: vec![api::Output::Change { coins }],
        ..empty_request()
    };
    let error = contract
        .refused("contract_transact", json!(change(vec![vnpt(1)])))
        .await;
    assert!(format!("{error:?}").contains("not caught up"), "{error:?}");
    wallet.follow(&setup).await;
    let balance = wallet.balance().await;

    let native_hash = NativeCurrency.hash();
    for params in [
        json!(["another", [vnpt_hash]]),
        json!(["another", [native_hash]]),
        json!(["another", [], { "port": 1, "token": "a\nb" }]),
        json!([CONTRACT, []]),
    ] {
        let error = another.refused("contract_register", params.clone()).await;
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
        let error = contract.refused("contract_transact", json!(request)).await;
        assert_eq!(-32000, error.code(), "{request:?}: {error:?}");
    }
    let mut misspelt = json!(change(vec![vnpt(1)]));
    misspelt["outputs"][0]["coin"] = json!([]);
    let error = contract.refused("contract_transact", misspelt).await;
    assert_eq!(-32602, error.code());
    assert!(wallet.transactions().await.is_empty());
    assert_eq!(balance, wallet.balance().await);

    // vNPT that no vault backs.
    let unbacked = contract.transact(&change(vec![vnpt(1)])).await;
    assert_ne!(balance, wallet.balance().await);
    for witnesses in [vec![], vec![vnpt_witness(&unbacked)]] {
        let error = contract
            .refused("contract_prove", json!([unbacked.id, witnesses]))
            .await;
        assert!(format!("{error:?}").contains("invalid"), "{error:?}");
        wallet
            .wait_for(&[(unbacked.id, TransactionStatus::Drafted)])
            .await;
    }
    assert!(wallet.pending().await.is_empty());
    let _: Value = contract.ok("contract_cancel", json!([unbacked.id])).await;
    let error = contract
        .refused(
            "contract_prove",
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
    payer.pay(&setup, &first.address, 5).await;
    wait_for(&wallet, vec![(0, npt(5))]).await;
    let created: api::CreatedAccount = wallet.ok("defi_createAccount", json!(["trading"])).await;
    assert_eq!(1, created.account);
    let second: api::Receive = wallet.ok("defi_receive", json!([1])).await;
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
    restored.follow(&setup).await;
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

/// A contract reaches only the account it is connected to, and only through its
/// own methods, and nothing of its is proven unless the user approves exactly
/// that transaction, with the passphrase, or always allows that connection. What
/// the user is shown counts as returning only what the account will find, and as
/// NPT only what it can spend. Connections outlive a restart, and a contract that
/// was disconnected is refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_contract_spends_only_what_the_user_allows() {
    let setup = Setup::new().await;
    let driver = Driver::new(Accounts::single(setup.scanner()), 10);
    let mut payer = InProcess::new(&setup, driver, setup.data_dir.join("payer")).await;
    payer.follow(&setup).await;
    payer.start_prover();

    let node = || Phrase::parse(PHRASE).unwrap().coin_type_node("").unwrap();
    let key_path = setup.data_dir.join("key");
    write_key_file(&key_path, &StoredNode::CoinType(node()), "secret").unwrap();
    let state_path = setup.data_dir.join("state");
    let open = |driver| {
        let (state_path, key_path) = (state_path.clone(), key_path.clone());
        let (signer, limit) = (Some(node()), APPROVAL_LIMIT);
        InProcess::with_key(&setup, driver, state_path, signer, Some(key_path), limit)
    };
    let accounts = || Accounts::of_node(node(), 3);
    let mut wallet = open(Driver::new(accounts(), 10)).await;
    wallet.follow(&setup).await;

    let client = wallet.client.clone();
    let wait_for = |account: u32, amount: NativeCurrencyAmount| {
        let client = client.clone();
        async move {
            eventually(&format!("{amount} in account {account}"), || async {
                let balance = client.call("defi_balance", json!([account])).await.ok()?;
                let balance: api::Balance = serde_json::from_value(balance).unwrap();
                (balance.available.0 == amount).then_some(())
            })
            .await;
        }
    };
    let first: api::Receive = wallet.ok("defi_receive", json!([])).await;
    payer.pay(&setup, &first.address, 10).await;
    wait_for(0, npt(10)).await;
    let _: api::CreatedAccount = wallet.ok("defi_createAccount", json!(["trading"])).await;
    let second: api::Receive = wallet.ok("defi_receive", json!([1])).await;
    payer.pay(&setup, &second.address, 5).await;
    wait_for(1, npt(5)).await;

    // Who may connect as what, and what a token opens.
    for (name, account) in [
        (CONTRACT, 2),
        ("", 0),
        ("Vaults", 0),
        ("../vaults", 0),
        (&"a".repeat(65), 0),
    ] {
        let error = wallet.refused("defi_connect", json!([name, account])).await;
        assert_eq!(-32000, error.code(), "{name}: {error:?}");
    }
    let in_first = wallet.connect(CONTRACT, 0).await;
    let in_second = wallet.connect(CONTRACT, 1).await;
    let another = wallet.connect("another", 0).await;
    wallet.refused("defi_connect", json!([CONTRACT, 0])).await;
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
    for method in ["contract_utxos", "contract_transact", "contract_address"] {
        let error = wallet.refused(method, json!([])).await;
        assert_eq!(-32601, error.code(), "{method}: {error:?}");
    }
    let stranger = HttpClient::with_bearer_token(format!("http://{}", wallet.address), "guess");
    assert!(stranger.call("contract_address", json!([])).await.is_err());

    // One type script belongs to one contract in each account.
    let vnpt_hash = Vault::vnpt().hash();
    let registered: api::Registered = in_first
        .ok("contract_register", json!([CONTRACT, [vnpt_hash]]))
        .await;
    assert_eq!((0, NETWORK), (registered.account, registered.network));
    let registered: api::Registered = in_second
        .ok("contract_register", json!([CONTRACT, [vnpt_hash]]))
        .await;
    assert_eq!(1, registered.account);
    let taken = json!(["another", [vnpt_hash]]);
    another.refused("contract_register", taken).await;
    let address: api::Receive = in_first.ok("contract_address", json!([])).await;
    assert_ne!(first.address, address.address, "an address is used once");
    let address: api::Receive = in_second.ok("contract_address", json!([])).await;
    let expected: api::Receive = wallet.ok("defi_receive", json!([1])).await;
    assert_eq!(expected, address);

    // Account 0 holds 10, but account 1 does not.
    let too_much = json!(paying(&elsewhere(), 6));
    let error = in_second.refused("contract_transact", too_much).await;
    assert!(format!("{error:?}").contains("at most"), "{error:?}");

    // What returns to account 0, and what only looks as if it did.
    let own: api::Receive = in_first.ok("contract_address", json!([])).await;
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
    assert_eq!((id, CONTRACT), (pending.id, pending.contract.as_str()));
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

    // The same contract in another account, and another contract in the same
    // one, do not reach the transaction. The user rejects it.
    for other in [&in_second, &another] {
        other.refused("contract_transaction", json!([id])).await;
        other.refused("contract_cancel", json!([id])).await;
        other.refused("contract_prove", json!([id, []])).await;
    }
    assert_eq!(
        TransactionStatus::WaitingForApproval,
        in_first.status(id).await
    );
    let _: Value = wallet.ok("defi_cancel", json!([id])).await;
    in_first.refused("contract_transaction", json!([id])).await;
    wait_for(0, npt(10)).await;

    // Whatever spends takes the passphrase, and the hash of what was shown.
    let drafted = in_second.transact(&paying(&elsewhere(), 1)).await;
    let id = drafted.id;
    assert_eq!(TransactionStatus::Drafted, in_second.status(id).await);
    for other in [&in_first, &another] {
        let error = other.refused("contract_prove", json!([id, []])).await;
        assert!(
            format!("{error:?}").contains("no such transaction"),
            "{error:?}"
        );
    }
    assert!(wallet.pending().await.is_empty());
    let kernel = TransactionKernel::decode(&drafted.kernel.0).unwrap();
    let hash = kernel.mast_hash();
    let early = json!([id, hash, "secret"]);
    wallet.refused("defi_approve", early).await;
    let _: Value = in_second.ok("contract_prove", json!([id, []])).await;
    let [pending] = wallet.pending().await.try_into().unwrap();
    assert_eq!((id, hash), (pending.id, pending.mast_hash));
    assert_eq!(kernel.timestamp + APPROVAL_LIMIT, pending.expires);
    let payments = json!([{ "address": elsewhere(), "amount": npt(1).to_nau().to_string() }]);
    for typed in [Value::Null, json!(""), json!("guess")] {
        for (method, params) in [
            ("defi_approve", json!([id, hash, typed])),
            ("defi_send", json!([payments, null, 0, typed])),
            ("defi_consolidate", json!([null, 0, typed])),
            ("defi_alwaysAllow", json!([CONTRACT, 1, true, typed])),
        ] {
            let error = wallet.refused(method, params).await;
            assert!(format!("{error:?}").contains("passphrase"), "{error:?}");
        }
    }
    let another_hash = json!([id, Digest::default(), "secret"]);
    wallet.refused("defi_approve", another_hash).await;

    // Always allowing approves nothing that waits already.
    let allow = json!([CONTRACT, 1, true, "secret"]);
    let _: Value = wallet.ok("defi_alwaysAllow", allow).await;
    assert_eq!(
        TransactionStatus::WaitingForApproval,
        in_second.status(id).await
    );
    let approval = json!([id, hash, "secret"]);
    let sent: api::Sent = wallet.ok("defi_approve", approval.clone()).await;
    assert_eq!(id, sent.id);
    assert_eq!(TransactionStatus::Queued, in_second.status(id).await);
    wallet.refused("defi_approve", approval).await;
    wallet.start_prover();
    setup.wait_for_mempool(1).await;
    setup.mine_mempool().await;
    let rest = npt(4).checked_sub(&sent.fee.0).unwrap();
    wait_for(1, rest).await;

    // Now the contract needs no approval in account 1, and still needs it in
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
    let off = json!([CONTRACT, 1, false]);
    let _: Value = wallet.ok("defi_alwaysAllow", off).await;
    let id = in_second.ask_for(&paying(&elsewhere(), 1)).await;
    assert_eq!(
        TransactionStatus::WaitingForApproval,
        in_second.status(id).await
    );

    // A disconnected contract's token opens nothing, and its transaction is
    // dropped. The other connection of the same contract stays.
    let _: Value = wallet.ok("defi_disconnect", json!([CONTRACT, 0])).await;
    assert!(in_first
        .client
        .call("contract_address", json!([]))
        .await
        .is_err());
    assert!(!in_first.token_file.exists());
    wait_for(0, npt(10)).await;
    let [pending] = wallet.pending().await.try_into().unwrap();
    assert_eq!(id, pending.id);

    // After a restart the connections are there, with their settings.
    let allow = json!(["another", 0, true, "secret"]);
    let _: Value = wallet.ok("defi_alwaysAllow", allow).await;
    let connections: Vec<api::ConnectedContract> = wallet.ok("defi_connections", json!([])).await;
    let shown: Vec<_> = connections
        .iter()
        .map(|connection| (connection.account, connection.always_allowed))
        .collect();
    assert_eq!(vec![(1, false), (0, true)], shown);
    assert_eq!(vec![vnpt_hash], connections[0].type_scripts);
    let driver = load(&state_path, None, accounts(), 10).unwrap().unwrap();
    let restarted = open(driver).await;
    restarted.follow(&setup).await;
    let reloaded: Vec<api::ConnectedContract> = restarted.ok("defi_connections", json!([])).await;
    assert_eq!(connections, reloaded);
    let token = cookie_hex(&std::fs::read(&in_second.token_file).unwrap());
    let url = format!("http://{}", restarted.address);
    let client = HttpClient::with_bearer_token(url, &token);
    client.call("contract_address", json!([])).await.unwrap();
    let dropped = client.call("contract_transaction", json!([id])).await;
    assert!(dropped.is_err());
}

/// A contract's transaction that is not approved in time is dropped, whether or
/// not its witnesses were given, and its inputs are available again.
#[tokio::test(flavor = "multi_thread")]
async fn a_transaction_not_approved_in_time_is_dropped() {
    let setup = Setup::new().await;
    let driver = Driver::new(Accounts::single(setup.scanner()), 10);
    let state_path = setup.data_dir.join("state");
    let limit = Timestamp::seconds(3);
    let wallet = InProcess::with_key(&setup, driver, state_path, None, None, limit).await;
    wallet.follow(&setup).await;
    let contract = wallet.connect(CONTRACT, 0).await;
    let balance = wallet.balance().await;

    let drafted = contract.transact(&paying(&elsewhere(), 1)).await;
    let asked_for = contract.ask_for(&paying(&elsewhere(), 1)).await;
    let [pending] = wallet.pending().await.try_into().unwrap();
    assert_ne!(balance, wallet.balance().await);
    eventually("both are dropped", || async {
        wallet.transactions().await.is_empty().then_some(())
    })
    .await;
    assert!(Timestamp::now() >= pending.expires);
    assert_eq!(balance, wallet.balance().await);
    contract
        .refused("contract_prove", json!([drafted.id, []]))
        .await;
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
    wallet.follow(&setup).await;
    wallet.start_prover();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let settings = service::Settings {
        wallet_url: format!("http://{}", wallet.address),
        wallet_directory: setup.data_dir.clone(),
        server: api::ContractServer {
            port: address.port(),
            token: "service-token".to_owned(),
        },
        birthday: BlockHeight::genesis(),
        depth: 10,
    };
    let vaults = VaultService::new(settings, HttpClient::new(format!("http://{}", setup.rpc)));
    tokio::spawn(vaults.clone().serve(listener));
    let url = format!("http://{address}");
    let client = HttpClient::with_bearer_token(url.clone(), "service-token");
    let stranger = HttpClient::with_bearer_token(url, "guess");

    let nau = |amount| npt(amount).to_nau().to_string();
    let ask = |method: &'static str, params: Value| {
        let client = client.clone();
        async move {
            let asked = client.call(method, params).await?;
            Ok::<_, JsonError>(serde_json::from_value::<service::Asked>(asked).unwrap().id)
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
                available: npt(available).into(),
                largest_vault: npt(largest_vault).into(),
            };
            eventually(&format!("{expected:?}"), || async {
                let balance = client.call("vault_balance", json!([])).await.unwrap();
                let balance: service::Balance = serde_json::from_value(balance).unwrap();
                (balance == expected).then_some(())
            })
            .await;
        }
    };

    let error = ask("vault_deposit", json!([nau(1)])).await.unwrap_err();
    assert!(format!("{error:?}").contains("connect sofun"), "{error:?}");
    let _: api::Connected = wallet.ok("defi_connect", json!(["sofun", 0])).await;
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
    assert!(format!("{error:?}").contains("still looking"), "{error:?}");
    let following = vaults.clone();
    tokio::spawn(async move { following.follow().await });
    holds(10, 10).await;
    assert!(stranger.call("vault_balance", json!([])).await.is_err());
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

/// `neptune-sofun` and its client deposit and withdraw with the wallet's
/// programs, as the README says.
#[tokio::test(flavor = "multi_thread")]
async fn neptune_sofun_works_through_the_command_line() {
    let setup = Setup::new().await;
    let user = Programs::new(&setup).await;
    let _wallet = user.start_wallet("").await;
    let port = free_port().await;
    let command = |program: &str| {
        let mut command = Command::new(program);
        command
            .args(["--network", "regtest", "--data-dir"])
            .arg(&setup.data_dir)
            .arg(format!("--port={port}"))
            .kill_on_drop(true);
        command
    };
    let _sofun = command(env!("CARGO_BIN_EXE_neptune-sofun"))
        .arg(format!("--plugin-address={}", setup.defi))
        .arg(format!("--wallet-port={}", user.port))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let sofun = |args: &'static [&'static str]| {
        let mut command = command(env!("CARGO_BIN_EXE_neptune-sofun-cli"));
        async move { result(command.args(args).output().await.unwrap()) }
    };

    eventually("neptune-sofun says that it is not connected", || async {
        let (success, output) = sofun(&["balance"]).await;
        assert!(!success, "{output}");
        output.contains("connect sofun").then_some(())
    })
    .await;
    user.ok(&["connect", "sofun"]).await;
    let (success, error) = sofun(&["deposit", "."]).await;
    assert!(!success && error.contains("not an amount"), "{error}");

    for (args, height, available, largest) in [
        (&["deposit", "2.5"], 5, "2.5 vNPT", "2.5 NPT"),
        (&["withdraw", "1"], 6, "1.5 vNPT", "1.5 NPT"),
    ] {
        let (success, output) = sofun(args).await;
        assert!(success, "{output}");
        // The last line is the command that approves the transaction.
        let approval = output.lines().last().unwrap();
        let approval = approval.strip_prefix("neptune-defi-wallet-cli ").unwrap();
        let approval: Vec<_> = approval.split(' ').collect();
        let (success, output) = user.cli_typing(&approval, "y\n").await;
        assert!(success, "{output}");
        setup.wait_for_mempool(1).await;
        setup.mine_mempool().await;
        user.wait_for_history(&format!("status: confirmed in block {height}"))
            .await;
        eventually("the balance changes", || async {
            let (success, balance) = sofun(&["balance"]).await;
            assert!(success, "{balance}");
            (field(&balance, "available") == available
                && field(&balance, "most in one withdrawal") == largest)
                .then_some(())
        })
        .await;
    }
}
