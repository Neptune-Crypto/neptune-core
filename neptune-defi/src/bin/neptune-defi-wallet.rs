//! `neptune-defi-wallet`, the wallet plugin of `neptune-defi`.
//!
//! It connects to `neptune-defi`, keeps the wallet's UTXOs in step with the
//! chain, and serves the JSON-RPC interface of [`neptune_defi::wallet::api`] on
//! 127.0.0.1.

use std::error::Error;
use std::io::IsTerminal;
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::path::Path;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use neptune_defi::cookie;
use neptune_defi::driver::Driver;
use neptune_defi::plugin;
use neptune_defi::plugin::Kind;
use neptune_defi::wallet::api;
use neptune_defi::wallet::daemon::Settings;
use neptune_defi::wallet::daemon::Wallet;
use neptune_defi::wallet::keys::read_key_file;
use neptune_defi::wallet::keys::write_key_file;
use neptune_defi::wallet::keys::CoinTypeNode;
use neptune_defi::wallet::keys::KeyError;
use neptune_defi::wallet::keys::Phrase;
use neptune_defi::wallet::keys::SeedManager;
use neptune_defi::wallet::keys::StateKey;
use neptune_defi::wallet::keys::StoredNode;
use neptune_defi::wallet::scan::Scanner;
use neptune_defi::wallet::state::load;
use neptune_defi::wallet::state::WalletState;
use neptune_primitives::block_height::BlockHeight;
use neptune_primitives::data_directory::DataDirectory;
use neptune_primitives::network::Network;
use neptune_rpc_client::http::HttpClient;
use neptune_wallet::scan_mode_configuration::ScanModeConfiguration;
use tokio::net::TcpListener;
use zeroize::Zeroizing;

/// The wallet of neptune-defi.
///
/// It holds the coins of the 24-word phrase imported with --import-phrase, or
/// else those of neptune-core's own wallet.
#[derive(Debug, Parser)]
struct Args {
    /// The network neptune-core runs on, as given to neptune-defi.
    #[clap(long, short, default_value = "main")]
    network: Network,

    /// neptune-core's data directory, as given to neptune-defi. It holds the
    /// plugin cookie and the wallet's own directory, `defi-wallet`.
    #[clap(long, value_name = "DIR")]
    data_dir: Option<PathBuf>,

    /// Where neptune-defi listens for plugins.
    #[clap(long, default_value_t = plugin::DEFAULT_ADDRESS, value_name = "ADDR")]
    plugin_address: SocketAddr,

    /// The port on 127.0.0.1 where the wallet serves its JSON-RPC interface.
    #[clap(long, default_value_t = api::DEFAULT_PORT)]
    port: u16,

    /// The height from which to scan the chain, if the wallet has not scanned
    /// it yet or scans it again. Coins received in an earlier block are not
    /// found.
    #[clap(long, default_value = "0", value_name = "HEIGHT")]
    birthday: u64,

    /// The fraction of the block reward that neptune-core gave the guesser
    /// when it composed, to find the composer's rewards. Only for the coins of
    /// neptune-core's wallet.
    #[clap(long, value_name = "FRACTION", value_parser = parse_fraction)]
    guesser_fraction: Option<f64>,

    /// How many blocks deep a reorganization may go without the wallet
    /// scanning the chain again.
    #[clap(long, default_value = "100", value_parser = clap::value_parser!(u64).range(1..))]
    depth: u64,

    /// Ask for a 24-word phrase and its passphrase, store the key they give,
    /// and exit.
    #[clap(long)]
    import_phrase: bool,
}

fn parse_fraction(typed: &str) -> Result<f64, String> {
    typed
        .parse()
        .ok()
        .filter(|fraction| (0.0..=1.0).contains(fraction))
        .ok_or_else(|| "not a number from 0 to 1".to_owned())
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();
    let result = if args.import_phrase {
        import_phrase(&args)
    } else {
        run(args).await
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("neptune-defi-wallet: {error}");
            ExitCode::FAILURE
        }
    }
}

fn data_directory(args: &Args) -> Result<DataDirectory, Box<dyn Error>> {
    DataDirectory::get(args.data_dir.clone(), args.network)
        .map_err(|error| format!("cannot determine neptune-core's data directory: {error}").into())
}

/// The file that holds the key of an imported phrase.
fn key_path(directory: &Path) -> PathBuf {
    directory.join("key")
}

/// Create the wallet's directory, which only the user may enter.
fn create_directory(directory: &Path) -> Result<(), Box<dyn Error>> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
        .create(directory)
        .map_err(|error| format!("cannot create {}: {error}", directory.display()).into())
}

/// Ask for a secret, without showing it if it is typed into a terminal. If the
/// standard input is not a terminal, the secret is its next line.
fn ask(prompt: &str) -> std::io::Result<Zeroizing<String>> {
    if std::io::stdin().is_terminal() {
        return rpassword::prompt_password(prompt).map(Zeroizing::new);
    }
    let mut line = Zeroizing::new(String::new());
    std::io::stdin().read_line(&mut line)?;
    let secret = line.trim_end_matches(['\r', '\n']);
    Ok(Zeroizing::new(secret.to_owned()))
}

fn import_phrase(args: &Args) -> Result<(), Box<dyn Error>> {
    let directory = api::wallet_directory(&data_directory(args)?);
    let path = key_path(&directory);
    if path.exists() {
        return Err(format!("there is a key in {} already", path.display()).into());
    }

    let phrase = Phrase::parse(&ask("24-word phrase (not shown): ")?)?;
    let passphrase = ask("Passphrase (empty for none): ")?;
    if passphrase != ask("The same passphrase again: ")? {
        return Err("the two passphrases differ".into());
    }
    let node = phrase.coin_type_node(&passphrase)?;

    create_directory(&directory)?;
    write_key_file(&path, &StoredNode::CoinType(node), &passphrase)?;
    eprintln!(
        "neptune-defi-wallet: stored the key in {}. It does not give the phrase back, so keep the \
         phrase{}.",
        path.display(),
        if passphrase.is_empty() {
            ""
        } else {
            " and the passphrase"
        }
    );
    Ok(())
}

/// The account whose coins the wallet holds.
struct Account {
    scanner: Scanner,
    name: String,
    signer: Option<CoinTypeNode>,
    state_key: Option<StateKey>,
}

/// Account 0 of the imported phrase, if there is one, or else the account of
/// `neptune-core`'s wallet.
fn open_account(
    data_directory: &DataDirectory,
    guesser_fraction: Option<f64>,
) -> Result<Account, Box<dyn Error>> {
    let num_future_keys = ScanModeConfiguration::default().num_future_keys() as u64;
    let path = key_path(&api::wallet_directory(data_directory));
    if !path.exists() {
        let seed_manager = SeedManager::from_wallet_dat(&data_directory.wallet_directory_path())?;
        return Ok(Account {
            name: seed_manager.account_name(),
            scanner: Scanner::new(seed_manager, num_future_keys, guesser_fraction),
            signer: None,
            state_key: None,
        });
    }

    let (stored, is_encrypted) = match read_key_file(&path, "") {
        Err(KeyError::WrongPassphrase) => (read_key_file(&path, &ask("Passphrase: ")?)?, true),
        stored => (stored?, false),
    };
    let state_key = is_encrypted.then(|| stored.state_key());
    let StoredNode::CoinType(node) = stored else {
        return Err("hardware wallets are not supported yet".into());
    };
    let seed_manager = SeedManager::viewing(node.viewing_node(0)?.viewing_entropy());
    let name = seed_manager.account_name();
    let signing_node = node.clone();
    let public_keys = Box::new(move |index: u64| {
        let index = u32::try_from(index).expect("an account has fewer than 2^31 keys");
        signing_node
            .signing_key(0, index)
            .expect("a BIP-32 derivation fails with probability below 2^-127")
            .public_key()
    });
    Ok(Account {
        scanner: Scanner::ml_dsa(seed_manager, public_keys, num_future_keys),
        name,
        signer: Some(node),
        state_key,
    })
}

async fn run(args: Args) -> Result<(), Box<dyn Error>> {
    let data_directory = data_directory(&args)?;
    let directory = api::wallet_directory(&data_directory);
    create_directory(&directory)?;

    // Two wallets would overwrite each other's state, and so lose track of
    // transactions they sent. The lock lasts as long as the file is open.
    let lock = std::fs::File::create(directory.join(".lock"))?;
    if lock.try_lock().is_err() {
        return Err(format!("another wallet is using {}", directory.display()).into());
    }

    let account = open_account(&data_directory, args.guesser_fraction)?;
    let state_path = directory.join(format!("state-{}", account.name));
    let depth = usize::try_from(args.depth)?;
    // The scanner is consumed by loading, so whether there is a state is asked
    // first.
    let driver = if state_path.exists() {
        load(
            &state_path,
            account.state_key.as_ref(),
            account.scanner,
            depth,
        )
        .map_err(|error| format!("cannot read {}: {error}", state_path.display()))?
        .ok_or("the state file disappeared")?
    } else {
        Driver::new(WalletState::new(account.scanner), depth)
    };

    let mut connection = plugin::connect(
        args.plugin_address,
        &plugin::cookie_path(&data_directory),
        "wallet",
        vec![Kind::Block],
    )
    .await
    .map_err(|error| {
        format!(
            "cannot connect to neptune-defi on {}: {error}",
            args.plugin_address
        )
    })?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, args.port))
        .await
        .map_err(|error| format!("cannot listen on port {}: {error}", args.port))?;
    let token = plugin::cookie_hex(&cookie::write(&api::cookie_path(&data_directory))?);

    let settings = Settings {
        network: args.network,
        birthday: BlockHeight::from(args.birthday),
        signer: account.signer,
        state_path,
        state_key: account.state_key,
    };
    let client = HttpClient::new(format!("http://{}", connection.rpc()));
    let (wallet, jobs) = Wallet::new(settings, client, driver);
    eprintln!(
        "neptune-defi-wallet: serving JSON-RPC on {}",
        listener.local_addr()?
    );

    // Each of these runs until the wallet stops, so the wallet stops when one
    // of them ends, also if it panics.
    let server = tokio::spawn({
        let wallet = wallet.clone();
        async move { wallet.serve(listener, &token).await }
    });
    let prover = tokio::spawn({
        let wallet = wallet.clone();
        async move { wallet.prove_and_submit(jobs).await }
    });
    tokio::select! {
        result = wallet.follow(&mut connection) => {
            result?;
            eprintln!("neptune-defi-wallet: neptune-defi closed the connection");
            Ok(())
        }
        result = server => Err(format!("the JSON-RPC server stopped: {result:?}").into()),
        result = prover => Err(format!("the prover stopped: {result:?}").into()),
    }
}
