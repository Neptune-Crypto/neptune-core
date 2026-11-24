use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::net::SocketAddr;
use std::num::NonZero;
use std::ops::RangeInclusive;
use std::path::PathBuf;
use std::sync::OnceLock;

use bytesize::ByteSize;
use clap::builder::RangedI64ValueParser;
use clap::builder::TypedValueParser;
use clap::Parser;
use itertools::Itertools;
use libp2p::multiaddr::Protocol;
use libp2p::Multiaddr;
use neptune_consensus::proof_abstractions::tasm::program::TritonVmProofJobOptions;
use neptune_consensus::proof_abstractions::tasm::prover_job::ProverJobSettings;
use neptune_consensus::proof_abstractions::triton_vm_env_vars::TritonVmEnvVars;
use neptune_consensus::proof_abstractions::triton_vm_job_queue::TritonVmJobPriority;
use neptune_consensus::proof_abstractions::tx_proving_capability::TxProvingCapability;
use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;
use neptune_mempool::transaction_proof_quality::TransactionProofQuality;
use neptune_mempool::tx_upgrade_filter::TxUpgradeFilter;
use neptune_primitives::network::Network;
use neptune_rpc_api::api::ops::Namespace;
use neptune_wallet::address::ReceivingAddress;
use neptune_wallet::fee_notification_policy::FeeNotificationPolicy;
use neptune_wallet::scan_mode_configuration::ScanModeConfiguration;
use num_traits::Zero;
use tracing::error;

use crate::application::config::auto_consolidation::AutoConsolidationSettings;
use crate::application::config::parser::multiaddr::parse_to_multiaddr;
use crate::application::config::parser::CliArgsParseError;
use crate::application::notify::check_notify_command;
use crate::state::mining::block_proposal::BlockProposalRejectError;

const MAX_NUM_INPUTS_FOR_PC_BACKED_TXS: u64 = 200;

/// The `neptune-core` command-line program starts a Neptune node.
#[derive(Parser, Debug, Clone)]
#[clap(author, version, about)]
pub struct Args {
    /// The data directory that contains the wallet and blockchain state
    ///
    /// The default varies by operating system, and includes the network, e.g.
    ///
    /// Linux:   /home/alice/.local/share/neptune/main
    ///
    /// Windows: C:\Users\Alice\AppData\Roaming\neptune\neptune\data\main
    ///
    /// macOS:   /Users/Alice/Library/Application Support/org.neptune.neptune/main
    #[clap(long, value_name = "DIR")]
    pub data_dir: Option<PathBuf>,

    /// A directory holding block data that can be used to bootstrap the state
    /// to speedup the initial block download.
    #[clap(long, value_name = "DIR")]
    pub import_blocks_from_directory: Option<PathBuf>,

    /// The number of blocks between each database flush during block-importing.
    ///
    /// A value of 0 disables automatic flushing during block-importing.
    /// Lower non-zero values flush more frequently, reducing memory usage but
    /// increasing I/O overhead. Higher values reduce flush frequency and I/O,
    /// but increase memory usage. If you run into memory issues during block-
    /// import, consider lowering this value.
    #[clap(long, default_value = "250")]
    pub(crate) import_block_flush_period: usize,

    /// Set this to disable block validation for a faster block-import.
    #[clap(long)]
    pub disable_validation_in_block_import: bool,

    /// Execute command when the best block changes (%s in cmd is replaced by
    /// block hash).
    ///
    /// A process is spawned to execute the command. The command's exit value
    /// is not checked. The process is spawned as a "fire and forget" process,
    /// meaning that the node software continues and does not wait for the
    /// spawned process to finish.
    ///
    /// The node refuses to start if the command names no program, or names
    /// one that is neither at the path given nor on `PATH`. If the program
    /// later fails to start, the node logs an error and carries on.
    ///
    /// Spaces separate the program from its arguments, and the arguments from
    /// each other, except inside double quotes, which may enclose a path that
    /// contains spaces. Backslashes and single quotes are ordinary characters.
    #[clap(long, value_name = "CMD")]
    pub(crate) block_notify: Option<String>,

    /// Execute command when a transaction enters the mempool (%s in cmd is
    /// replaced by the transaction's id).
    ///
    /// A transaction whose proof is upgraded, or which is updated to a new
    /// block, enters the mempool anew, so the command may run more than once
    /// for the same id. Otherwise, it behaves like the block-notify command.
    #[clap(long, value_name = "CMD")]
    pub(crate) tx_notify: Option<String>,

    /// Execute command when the node adopts a new block proposal (%s in cmd is
    /// replaced by the hash of the proposal's block body).
    ///
    /// A block proposal is a block that lacks only its proof-of-work. The node
    /// adopts one when it composes it, and when a peer sends one that builds on
    /// the tip and pays guessers more than the current one, unless the node has
    /// a proposal of its own. Otherwise, it behaves like the block-notify
    /// command.
    #[clap(long, value_name = "CMD")]
    pub(crate) proposal_notify: Option<String>,

    /// Ban connections to and from the given IP address.
    ///
    /// If a libp2p Multiaddr is supplied, the underlying IP address will be
    /// exctracted.
    ///
    /// E.g.: --ban 1.2.3.4 --ban /ip4/8.8.4.4/udp/1337/quic-v1
    #[structopt(long = "ban", value_parser(parse_to_multiaddr))]
    pub(crate) bans: Vec<Multiaddr>,

    /// The threshold at which a peer's standing is considered “bad”. Current
    /// connections to peers in bad standing are terminated. Connection attempts
    /// from peers in bad standing are refused.
    ///
    /// For a list of reasons that cause bad standing, see
    /// [NegativePeerSanction](neptune_p2p::peer::NegativePeerSanction).
    #[clap(
        long,
        default_value = "1000",
        value_name = "VALUE",
        value_parser = clap::value_parser!(u16).range(1..),
    )]
    pub(crate) peer_tolerance: u16,

    /// Only connect to the peers specified by --peer.
    ///
    /// Implies --no-incoming. Dials no other peers and takes no part in peer
    /// discovery.
    #[arg(long)]
    pub restrict_peers_to_list: bool,

    /// Do not serve this node's archival mutator set to peers that request
    /// it. Serving is announced in the handshake.
    #[arg(long)]
    pub no_serve_archival_mutator_set: bool,

    /// Hashes, as a power of two, a peer must spend on a request to download
    /// this node's archival mutator set. Announced in the handshake. Defaults
    /// to a value per network.
    #[arg(long, value_parser = clap::value_parser!(u8).range(..=63))]
    pub archival_mutator_set_work: Option<u8>,

    /// Accept no incoming connections: listen on no port, reserve no relay
    /// slots, and run no peer loop over a connection a peer opened. Outgoing
    /// connections are unaffected.
    #[arg(long)]
    pub no_incoming: bool,

    /// Maximum number of peers to run peer loops with.
    ///
    /// Will not prevent outgoing connections made with `--peer`.
    /// Set this value to 0 to refuse all peer loops but those.
    #[clap(
        long,
        default_value = "10",
        value_name = "COUNT",
        value_parser = clap::value_parser!(u16).map(|u| usize::from(u)),
    )]
    pub max_num_peers: usize,

    /// Maximum number of peers to accept from each IP address.
    ///
    /// Multiple nodes can run on the same IP address which would either mean
    /// that multiple nodes run on the same machine, or multiple machines are
    /// on the same network that uses Network Address Translation and has one
    /// public IP.
    #[clap(long, default_value = "4")]
    pub(crate) max_connections_per_ip: Option<usize>,

    /// Maximum number of inbound connections to accept from each address
    /// prefix, /24 for IPv4 and /64 for IPv6, which is the granularity at which
    /// one operator usually controls addresses.
    #[clap(long, default_value = "8")]
    pub(crate) max_connections_per_prefix: Option<usize>,

    /// Maximum number of inbound connection attempts to accept from one IP
    /// address per minute, includes refused attempts.
    #[clap(long, default_value = "6")]
    pub(crate) max_connection_attempts_per_ip_per_minute: Option<usize>,

    /// Maximum number of blocks to serve to one peer per minute. A block is
    /// read from disk and is up to 8 megabytes on the wire; a peer requesting
    /// more is refused and sanctioned. Lower this to protect a slow uplink.
    #[clap(long, default_value = "1000", value_name = "COUNT")]
    pub(crate) max_blocks_served_per_minute: u32,

    /// Handshake timeout in seconds.
    ///
    /// The timeout used for all messages received and sent during the handshake
    /// protocol for incoming connections, and outgoing connections. Can be
    /// lowered if the client is attacked by many connection attempts. Can be
    /// raised if client is running on a machine with a bad internet connection.
    #[clap(long, default_value = "4", value_name = "SECONDS")]
    pub(crate) handshake_timeout: u8,

    /// Do not act as a relay server for peers behind NATs.
    ///
    /// By default, the node offers relay reservations so that peers behind
    /// NATs can be reached through it. Setting this flag turns that service
    /// off. The node can still use other nodes this way.
    #[clap(long)]
    pub(crate) disable_relay_server: bool,

    /// If this flag is set, the node will refuse to initiate a transaction.
    /// This flag makes sense for machines whose resources are dedicated to
    /// composing, and which must do so in a regular and predictable manner,
    /// undisrupted by transaction initiation tasks. To spend funds from the
    /// wallet of a node where this flag is set, either restart it and drop the
    /// flag, or else copy the wallet file to another machine.
    #[clap(long, alias = "notx")]
    pub(crate) no_transaction_initiation: bool,

    /// Enable automatic consolidation of UTXOs.
    ///
    /// If this flag is set, whenever there are four or more UTXOs managed by
    /// the wallet, the client will initiate and broadcast a transaction that
    /// sends UTXOs to either the next unused symmetric key, or else the given
    /// address.
    ///
    /// Examples:
    ///
    /// ```text
    /// --auto-consolidate [nolgam14nguf3jkf.....rfg348f]
    /// ```
    // OK to suppress this linter rule because we are parsing and the nested
    // type tells clap how to parse.
    #[expect(clippy::option_option)]
    #[clap(long, default_value = None)]
    pub(crate) auto_consolidate: Option<Option<String>>,

    /// Whether or not to accept that the consolidation transactions generate
    /// lustrations, which is the public revelation of the input UTXOs.
    ///
    /// The consensus rules may require the inputs to be lustrated, since this
    /// acts as a transparency gateway ensuring that the historically printed
    /// amount has not exceeded the intended limit.
    #[clap(long)]
    pub(crate) accept_consolidation_lustrations: bool,

    #[clap(skip)]
    pub(crate) auto_consolidate_cache: OnceLock<AutoConsolidationSettings>,

    /// Number of inputs per automated consolidation transaction. Will never
    /// auto-consolidate with any other number of inputs than this.
    ///
    /// Sets the number of inputs that each consolidation transaction will
    /// contain.
    #[clap(long, default_value = "8", value_name = "NUM_INPUTS")]
    pub(crate) num_consolidation_inputs: u8,

    /// Specify environment variables for Triton VM for a given (log2 of) the
    /// padded height. Can be used to control the environment variables
    /// `TVM_LDE_TRACE` and `RAYON_NUM_THREADS` as a function of the proof's
    /// padded height. These environment variable affect Triton VM's performance
    /// and RAM consumption. For very high padded heights, you can use this
    /// value to guarantee that RAM consumption is limited such that the proof
    /// can be produced. These environment variables are only seen by the
    /// spawned Triton VM instances, not by neptune-core.
    ///
    /// Syntax: <log_2(padded height)>:'<key_0>=<value_0> <key_1>=<value_1> ...'
    ///
    /// Example:
    ///  --triton-vm-env-vars='24:"RAYON_NUM_THREADS=90 TVM_LDE_TRACE=no_cache",25:"RAYON_NUM_THREADS=45 TVM_LDE_TRACE=no_cache"'
    #[clap(long, default_value = "")]
    pub triton_vm_env_vars: TritonVmEnvVars,

    /// Whether to expend computational resources on upgrading proofs for 3rd
    /// party transactions, i.e. for transactions that this node is not party
    /// to. This is the 1st step of three-step mining. Transaction fees can be
    /// collected through this process. Note that upgrading transaction proofs
    /// involves the computationally expensive task of producing STARK proofs.
    /// You should have plenty of cores and probably at least 128 GB of RAM.
    #[clap(long)]
    pub tx_proof_upgrading: bool,

    /// If [`Self::tx_proof_upgrading`] is set, only upgrade transactions that
    /// match this filter. Syntax: `--tx-upgrade-filter <divisor>:<remainder>`
    ///
    /// Only upgrade transactions where txid % divisor == remainder.
    /// Example: `--tx-upgrade-filter 4:2`
    ///
    /// Setting the filter to e.g. '4:2' means that this node will on average
    /// only upgrade one out of four transactions. Specifically those whose
    /// txid modulo 4 is 2.
    ///
    /// Can be used to avoid duplicate work where multiple machines upgrade the
    /// same transaction. Useful if the same entity controls multiple nodes that
    /// all do transaction proof upgrading. If this flag is not set that
    /// corresponds to the "1:0" filter, a filter that matches on all
    /// transactions.
    #[arg(long, default_value = "1:0")]
    pub(crate) tx_upgrade_filter: TxUpgradeFilter,

    /// Determines the fraction of the transaction fee consumed by this node as
    /// a reward either for upgrading transaction proofs. Ignored unless
    /// proof upgrading is activated.
    #[clap(long, default_value = "0.6", value_parser = fraction_validator)]
    pub(crate) gobbling_fraction: f64,

    /// Determines the minimum fee to take as a reward for upgrading 3rd party
    /// transaction proofs. Foreign transactions where a fee below this
    /// threshold cannot be collected by proof upgrading will not be upgraded.
    #[clap(long, default_value = "0.01", value_parser = NativeCurrencyAmount::coins_from_str)]
    pub min_gobbling_fee: NativeCurrencyAmount,

    /// Minimum fee value for ProofCollection-backed transaction per input.
    ///
    /// Transactions with fees lower than this will not be requested from
    /// peers, will not be inserted into the mempool, and will not be
    /// relayed to peers.
    ///
    /// The value is per input. So the fee must be at least this value times
    /// the number of inputs in the transaction for the transaction to be
    /// relayed to peers.
    #[clap(long, default_value = "0.0005", value_parser = NativeCurrencyAmount::coins_from_str)]
    pub(crate) min_relay_pctx_fee_per_input: NativeCurrencyAmount,

    /// If set, all mining rewards will be sent to this address, including fees
    /// collected for transaction proof upgrading.
    ///
    /// Setting this value allows for cold-mining, the process where a machine
    /// collects various mining rewards without holding the secret key to the
    /// address where the rewards are sent.
    ///
    /// If set, guesser rewards, transaction proof upgrading rewards, and
    /// composer rewards will be sent to this address. However, a custom
    /// coinbase distribution takes precendence over this value, in terms of the
    /// composer rewards.
    ///
    /// The method [`Self::mining_address()`] should be preferred when
    /// reading this value.
    #[clap(long)]
    pub mining_address: Option<String>,

    #[clap(skip)]
    pub(crate) mining_address_cache: OnceLock<Option<ReceivingAddress>>,

    /// Accept no transactions from peers, only blocks. Own transactions are
    /// still sent. Saves most of the node's bandwidth, but lets peers know
    /// that the transactions that are announced originate from this node.
    #[clap(long, conflicts_with = "compose")]
    pub(crate) blocks_only: bool,

    /// Whether to produce block proposals, which is the 2nd step of three-step
    /// mining. Note that composing block proposals involves the computationally
    /// expensive task of producing STARK proofs. You should have plenty of
    /// cores and probably at least 128 GB of RAM.
    #[clap(long)]
    pub(crate) compose: bool,

    /// When compsing, the maximum number of single proof backed transactions
    /// that will be merged from the mempool.
    ///
    /// Increasing this beyond the default value of 1 will slow down
    /// composition.
    #[clap(long, default_value = "1")]
    pub(crate) max_num_compose_mergers: NonZero<usize>,

    /// When composing, the minimum fee a transaction must pay for each leaf
    /// proof its inputs add to the block's SWBF update tree. Inputs below the
    /// proving complexity threshold dictated by the consensus rules are
    /// included at a marginal cost of zero, since that proving work has to be
    /// done anyway.
    #[clap(long, default_value = "0.2", value_parser = NativeCurrencyAmount::coins_from_str)]
    pub(crate) min_fee_per_swbf_leaf: NativeCurrencyAmount,

    /// When composing, the fee the transactions a new proposal adds to the
    /// composer's earlier proposal on the same tip must pay together, for
    /// the new proposal to be built.
    #[clap(long, default_value = "0.1", value_parser = NativeCurrencyAmount::coins_from_str)]
    pub(crate) min_fee_per_recomposition: NativeCurrencyAmount,

    /// By default, a composer will share block proposals with all peers. If
    /// this flag is set, the composer will *not* share their block proposals.
    #[clap(long)]
    pub(crate) secret_compositions: bool,

    /// If set, node will only accept block proposals from these IP addresses.
    ///
    /// Multiple IP address can be set in which case the node will accept
    /// block proposals from any node connected from an IP in this list. Apart
    /// from ignoring all other block proposals, this argument does not change
    /// the proposal-selection behavior, meaning that the node will still pick
    /// the most favorable block proposal in terms of guesser rewards, as long
    /// as they are shared from any of these IPs.
    ///
    /// Example: `--whitelisted-composer=8.8.8.8 --whitelisted-composer=8.8.4.4`
    ///          `--whitelisted-composer=2001:db8:3333:4444:5555:6666:7777:8888`
    #[clap(long = "whitelisted-composer")]
    pub(crate) whitelisted_composers: Vec<IpAddr>,

    /// If set, all composition from peers will be ignored.
    #[clap(long)]
    pub(crate) ignore_foreign_compositions: bool,

    /// Regulates the fraction of the block subsidy that a composer sends to the
    /// guesser.
    /// Value must be between 0 and 1.
    ///
    /// The remainder goes to the composer. This flag is ignored if the
    /// `compose` flag is not set.
    #[clap(long, default_value = "0.5", value_parser = fraction_validator)]
    pub guesser_fraction: f64,

    /// The minimum fraction that a guesser will require from the composer
    /// before they start guessing. Block proposals with a guesser fraction
    /// below this number will not cause guessing to start.
    ///
    /// Only applies to external block proposals. Own block proposals will
    /// always be guessed on if both composition and guessing is set.
    #[clap(long, default_value = "0.5", value_parser = fraction_validator)]
    pub(crate) minimum_guesser_fraction: f64,

    /// Whether to engage in guess-nonce-and-hash, which is the 3rd step in
    /// three-step mining. If this flag is set and the `compose` flag is not
    /// set, then the client will rely on block proposals from other nodes. In
    /// this case, it will always pick the most profitable block proposal.
    ///
    /// If this flag is set and the `compose` flag is set, then the client will
    /// always guess on their own block proposal.
    #[clap(long)]
    pub(crate) guess: bool,

    /// Set the number of threads to use while guessing. When no value is set,
    /// the number is set to the number of available cores.
    #[clap(long)]
    pub(crate) guesser_threads: Option<usize>,

    /// If this node guesses, it will set the version field of the header to
    /// this value. The version field can be used for signaling.
    #[clap(long)]
    pub(crate) guesser_version: Option<u64>,

    /// Whether to keep the UTXO notifications for composer fees and
    /// proof-upgrader fees off chain.
    ///
    /// Composers and proof-upgraders can gobble a portion of the fee of
    /// transactions they work on, by directing it to an output only they can
    /// spend. By default, an announcement is added to the transaction to
    /// enable the composer or proof-upgrader to recover such UTXOs after
    /// restoring the wallet from seed phrase. This announcement is
    /// encryped by default under a symmetric key.
    ///
    /// Valid options:
    ///
    ///  - `on-chain-symmetric` (default) On-chain backups using symmetric key
    ///    ciphertexts.
    ///
    ///  - `on-chain-generation` On-chain backups using generation addresses,
    ///    which means that public key encryption is used instead. Note that
    ///    public key ciphertexts are significantly larger (and thus take up
    ///    more blockchain space) than symmetric ciphertexts.
    ///
    ///  - `off-chain` Avoid on-chain backups. Saves blockchain space, but risks
    ///    loss of funds. Enable only if you know what you are doing.
    ///
    /// This flag does not apply to guesser fees because those UTXOs are
    /// generated automatically.
    #[clap(long, default_value = "on-chain-symmetric", value_parser = FeeNotificationPolicy::parse)]
    pub(crate) fee_notification: FeeNotificationPolicy,

    /// Prune the mempool when it exceeds this size in RAM.
    ///
    /// Units: B (bytes), K (kilobytes), M (megabytes), G (gigabytes)
    ///
    /// E.g. --max-mempool-size 500M
    #[clap(long, default_value = "1G", value_name = "SIZE")]
    pub(crate) max_mempool_size: ByteSize,

    /// Port on which to listen for standard (AKA. legacy) TCP peer connections.
    #[clap(long, default_value = "9798", value_name = "PORT")]
    pub peer_port: u16,

    /// Port on which to listen for RPC connections.
    #[clap(long, default_value = "9799", value_name = "PORT")]
    pub rpc_port: u16,

    /// Port on which to listen for libp2p QUIC peer connections.
    #[clap(long, default_value = "9800", value_name = "PORT")]
    pub quic_port: u16,

    /// Port on which to listen for libp2p TCP peer connections.
    #[clap(long, default_value = "9801", value_name = "PORT")]
    pub tcp_port: u16,

    /// IP on which to listen for peer connections. Will default to all network
    /// interfaces, IPv4 and IPv6.
    #[clap(short, long, default_value = "::")]
    pub peer_listen_addr: IpAddr,

    /// Public IP where the node is reachable.
    ///
    /// Only use for globally accessible IPs. Setting this value overrides
    /// libp2p AutoNAT behaviour. If no public IPs are set, libp2p's AutoNAT
    /// protocol will automatically try to guess the NAT status and external
    /// addresses.
    ///
    /// Examples:
    /// ```text
    /// --public-ip 93.7.1.1 --public-ip 2001:db8::1428:57ab
    /// ```
    #[structopt(long = "public-ip")]
    pub public_ips: Vec<IpAddr>,

    /// Maximum number of blocks that the client can catch up to without going
    /// into sync mode.
    ///
    /// Default: 100.
    ///
    /// The process running this program should have access to enough RAM: at
    /// least the number of blocks set by this argument multiplied with the max
    /// block size (around 2 MB). Probably 1.5 to 2 times that amount for good
    /// margin.
    // Notice that the minimum value here may not be less than
    // [SYNC_CHALLENGE_POW_WITNESS_LENGTH](crate::models::peer::SYNC_CHALLENGE_POW_WITNESS_LENGTH)
    // as that would prevent going into sync mode.
    #[clap(long, default_value = "100", value_parser(RangedI64ValueParser::<usize>::new().range(10..100000)))]
    pub sync_mode_threshold: usize,

    /// By default the node will attempt to resume a previously aborted sync
    /// process, whose blocks are stored in a temporary directory. Set this flag
    /// to instruct the node ensure it is working in its own temporary directory
    /// if a sync process is started.
    #[clap(long)]
    pub(crate) no_resume_sync: bool,

    /// Override the directory used to store downloaded blocks during sync.
    ///
    /// Defaults to a subdirectory under the system temp dir. Setting this is
    /// handy when the temp partition is too small or you want sync data to
    /// survive reboots. The directory is created if it doesn't exist.
    #[clap(long, value_name = "DIR")]
    pub sync_dir: Option<PathBuf>,

    /// Override the version advertised in the peer handshake. Not settable
    /// from the command line. Tests use it to exercise behavior that is gated
    /// on peer versions.
    #[clap(skip)]
    pub advertised_version: Option<String>,

    /// Multiaddrs (or IPs) of nodes to connect to, e.g.:
    /// ```text
    /// --peer /ip4/8.8.8.8 \
    /// --peer /ip4/8.8.4.4/udp/1337/quic-v1 \
    /// --peer /ip4/51.15.139.238/udp/9800/quic-v1 \
    /// --peer /ip4/139.162.193.206/tcp/9801 \
    /// --peer /ip6/2001:bc8:17c0:41e:46a8:42ff:fe22:e8e9/tcp/9801
    /// ```
    ///
    /// Connections are made over libp2p only. An address on the legacy TCP
    /// port (9798) is not dialed.
    ///
    /// It's easier to connect without `/p2p/...` in the end of the address.
    ///
    /// The trust assumptions are interpreted in spirit of libp2p Multiaddr.
    ///
    /// - without `/p2p/...` it will be adding any peer found on the endpoint;
    /// - with `/p2p/...` connections to the given endpoint will fail if the
    ///   `PeerId` there had changed; and it will continue to try to reach this
    ///   peer indefinitely.
    #[structopt(long = "peer", value_parser(parse_to_multiaddr))]
    pub peers: Vec<Multiaddr>,

    /// Generate a fresh identity for this session only.
    #[clap(long)]
    pub(crate) incognito: bool,

    /// Generate a new identity to use going forward.
    ///
    /// Back up the old identity file.
    #[clap(long)]
    pub(crate) new_identity: bool,

    /// Use the identity contained in the given file.
    #[clap(long)]
    pub(crate) identity_file: Option<String>,

    /// Specify network, `main`, `alpha`, `beta`, `testnet`, or `regtest`
    #[structopt(long, default_value = "main", short)]
    pub network: Network,

    /// Max number of membership proofs stored per owned UTXO. Archival nodes
    /// do not need to store membership proofs.
    #[structopt(long, default_value = "0")]
    pub(crate) number_of_mps_per_utxo: usize,

    /// Configure how complicated proofs this machine is capable of producing.
    /// If no value is set, this parameter is estimated. For privacy, this level
    /// must not be set to [`TxProvingCapability::LockScript`], as this leaks
    /// information about amounts and input/output UTXOs.
    ///
    /// Proving the lockscripts is mandatory, since this is what prevents others
    /// from spending your coins.
    ///
    /// e.g. `--tx-proving-capability=singleproof` or
    /// `--tx-proving-capability=proofcollection`.
    #[clap(long)]
    pub tx_proving_capability: Option<TxProvingCapability>,

    /// Cache for the proving capability. If the above parameter is not set, we
    /// want to estimate proving capability and afterwards reuse the result from
    /// previous estimations. This argument cannot be set from CLI, so clap
    /// ignores it.
    #[clap(skip)]
    pub(crate) tx_proving_capability_cache: OnceLock<TxProvingCapability>,

    /// Enable tokio tracing for consumption by the tokio-console application
    /// note: this will attempt to connect to localhost:6669
    #[structopt(long, name = "tokio-console", default_value = "false")]
    pub tokio_console: bool,

    /// Sets the max program complexity limit for proof creation in Triton VM.
    ///
    /// Triton VM's prover complexity is a function of something called padded height
    /// which is always a power of two. A basic proof has a complexity of 2^11.
    /// A powerful machine in 2024 with 128 CPU cores can handle a padded height of 2^23.
    ///
    /// This limit can be increased to 2^24 if the [Self::triton_vm_env_vars]
    /// argument is used to decrease RAM consumption at these bigger proof
    /// sizes.
    ///
    /// if the limit is reached while mining, a warning is logged and mining will pause.
    /// non-mining operations may panic and halt neptune-core
    ///
    /// no limit is applied if unset.
    #[structopt(long, short, value_parser = clap::value_parser!(u8).range(10..32))]
    pub max_log2_padded_height_for_proofs: Option<u8>,

    /// Sets the maximum number of proofs in a `ProofCollection` that can be
    /// recursively combined into a `SingleProof` by this machine. I.e. how big
    /// STARK proofs this machine can produce.
    #[clap(long, default_value = "16")]
    pub(crate) max_num_proofs: usize,

    /// Disables the cookie_hint RPC API
    ///
    /// client software can ask for a cookie hint to automatically determine the
    /// root data directory used by a running node, which enables loading a
    /// cookie file for authentication.
    ///
    /// Exposing the data directory leaks some privacy. Disable to prevent.
    #[clap(long)]
    pub disable_cookie_hint: bool,

    /// Scan incoming blocks for inbound transactions.
    ///
    /// Keys are generated deterministically from the secret seed and a
    /// derivation index, and a counter recording the most recently used index
    /// is stored. By default, incoming blocks are scanned for inbound
    /// transactions tied to any key derived from indices smaller than this
    /// counter.
    ///
    /// However, this counter can be lost, for instance after importing the
    /// secret seed onto a new machine. In such cases, this subcommand will
    /// instruct the client to scan incoming blocks for transactions tied to
    /// future derivation indices --
    /// [`ScanModeConfiguration`]`::default().num_future_keys()` by default, but
    /// this parameter can be adjusted with the `--scan-keys` subcommand.
    ///
    /// The argument to this subcommand is the range of blocks where this extra-
    /// ordinary scanning step takes place. If no argument is supplied, the step
    /// takes place for every incoming block.
    ///
    /// Examples:
    ///  - `neptune-core --scan-blocks ..` (scan all blocks; this is the
    ///    default)
    ///  - `neptune-core --scan-blocks ..1337` (everything up to 1337)
    ///  - `neptune-core --scan-blocks 1337..` (1337 and everything after)
    ///  - `neptune-core --scan-blocks 13..=37` (13, 37, and everything in
    ///    between)
    ///  - `neptune-core --scan-blocks 13:37` (python index ranges also work)
    //
    // Everything above should constitute the help documentation for this
    // command, with the exception of the concrete value for the default number
    // of future indices. To present the user with that piece of information,
    // we override this docstring by setting `long_help`, which allows us to
    // invoke `format!` and embed the integer.
    #[clap(long, value_parser = parse_range, action = clap::ArgAction::Set,
        num_args = 0..=1, long_help = format!(
            "\
    Keys are generated deterministically from the secret seed and a\n\
    derivation index, and a counter recording the most recently used index\n\
    is stored. By default, incoming blocks are scanned for inbound\n\
    transactions tied to any key derived from indices smaller than this\n\
    counter.\n\
    \n\
    However, this counter can be lost, for instance after importing the\n\
    secret seed onto a new machine. In such cases, this subcommand will\n\
    instruct the client to scan incoming blocks for transactions tied to\n\
    future derivation indices -- {} by default, but this parameter can be\n\
    adjusted with the `--scan-keys` subcommand.\n\
    \n\
    The argument to this subcommand is the range of blocks where this extra-\n\
    ordinary scanning step takes place. If no argument is supplied, the step\n\
    takes place for every incoming block.\n\
    \n\
    Examples: \n\
     - `neptune-core --scan-blocks ..` (scan all blocks; this is the default)\n\
     - `neptune-core --scan-blocks ..1337` (everything up to 1337)\n\
     - `neptune-core --scan-blocks 1337..` (1337 and everything after)\n\
     - `neptune-core --scan-blocks 13..=37` (13, 37, and everything in\n\
       between)\n\
     - `neptune-core --scan-blocks 13:37` (python index ranges also work)",
    ScanModeConfiguration::default().num_future_keys()
        ))]
    pub(crate) scan_blocks: Option<RangeInclusive<u64>>,

    /// Scan incoming blocks for inbound transactions.
    ///
    /// Keys are generated deterministically from the secret seed and a
    /// derivation index, and a counter recording the most recently used index
    /// is stored. By default, incoming blocks are scanned for inbound
    /// transactions tied to any key derived from indices smaller than this
    /// counter.
    ///
    /// However, this counter can be lost, for instance after importing the
    /// secret seed onto a new machine. In such cases, this subcommand will
    /// instruct the client to scan incoming blocks for transactions tied to the
    /// next k derivation indices, where k is the argument supplied.
    ///
    /// When this flag is set, by default all blocks will be scanned. The
    /// subcommand `--scan-blocks` can be used to restrict the range of blocks
    /// that undergo this scan.
    ///
    /// Example: `neptune-core --scan-keys 42`
    #[clap(long)]
    pub(crate) scan_keys: Option<usize>,

    /// Construct and maintain a UTXO index
    ///
    /// If set, all announcements and inputs in all processed blocks will be
    /// indexed in a database that enables a fast rescan for the discovery of
    /// all balance-affecting inputs and outputs of blocks.
    ///
    /// If blocks have already been processed without this flag active, and the
    /// flag is later activated, all blocks up to the current tip will be
    /// indexed, when a new block is set as tip. This process might take some
    /// time (tens of minutes).
    #[clap(long)]
    pub utxo_index: bool,

    /// Enable JSON/HTTP RPC.
    /// You can optionally specify an address and port (default: 127.0.0.1:9797).
    /// If not given, RPC is disabled.
    #[clap(
        long,
        default_missing_value = "127.0.0.1:9797",
        num_args = 0..=1,
        value_name = "ADDR"
    )]
    pub listen_rpc: Option<SocketAddr>,

    /// RPC modules to enable.
    /// Specifies which sets of RPC methods are exposed (e.g., node or chain).
    /// By default, both "node" and "chain" modules are enabled.
    ///
    /// WARNING: Activating some of these endpoints may expose wallet secrets
    /// through the JSON/HTTP RPC. Make sure you don't activate the wrong ones
    /// on an unsecured network.
    #[clap(
        long,
        value_parser = clap::value_parser!(Namespace),
        use_value_delimiter = true,
        default_value = "Node,Chain",
        value_name = "NAMESPACES"
    )]
    pub rpc_modules: Vec<Namespace>,

    /// Enable unsafe RPC methods over all transports (e.g., HTTP).
    ///
    /// WARNING: Enabling this exposes dangerous RPC behavior and should only be used in
    /// isolated, controlled environments.
    ///
    /// This may result in:
    /// - Denial of Service (DoS) by triggering heavy or expensive computations.
    /// - Exposure of internal node state or metrics that could aid an attacker.
    /// - Misconfigurations leading to unexpected or unsafe behavior.
    #[clap(long)]
    pub unsafe_rpc: bool,
}

impl Default for Args {
    fn default() -> Self {
        let empty: Vec<String> = vec![];
        Self::parse_from(empty)
    }
}

fn fraction_validator(s: &str) -> Result<f64, String> {
    let value = s
        .parse::<f64>()
        .map_err(|_| format!("`{s}` isn't a valid float"))?;
    if (0.0..=1.0).contains(&value) {
        Ok(value)
    } else {
        Err(format!("Fraction must be between 0 and 1, got {value}"))
    }
}

/// Parses strings that represent ranges of non-negative integers, in either
/// rust or python (index-range) format.
///
/// Disallows empty ranges.
fn parse_range(unparsed_range: &str) -> Result<RangeInclusive<u64>, String> {
    if unparsed_range.is_empty() {
        return Ok(0..=u64::MAX);
    }

    let range_parts = if unparsed_range.contains("..") {
        unparsed_range.split("..")
    } else {
        unparsed_range.split(":")
    };

    let Some((start, end)) = range_parts.collect_tuple() else {
        let error_message = format!(
            "Invalid range: \"{unparsed_range}\". \
            Syntax: `start..end`, `start..=end`, or `start:end`"
        );
        return Err(error_message);
    };

    let start = start
        .is_empty()
        .then_some(Ok(0))
        .or_else(|| Some(start.parse()))
        .unwrap()
        .map_err(|e| format!("Invalid start \"{start}\" in range \"{unparsed_range}\": {e:?}"))?;

    let end = if end.is_empty() {
        u64::MAX
    } else {
        let format_error =
            |e| format!("Invalid end \"{end}\" in range \"{unparsed_range}\": {e:?}");
        if let Some(end_inclusive) = end.strip_prefix('=') {
            end_inclusive.parse().map_err(format_error)?
        } else {
            end.parse::<u64>()
                .map_err(format_error)?
                .checked_sub(1)
                .ok_or_else(|| format!("Range upper bound \"{end}\" is invalid when excluded"))?
        }
    };

    if start > end {
        return Err(format!(
            "Range \"{unparsed_range}\" is invalid: lower bound exceeds upper bound"
        ));
    }

    Ok(start..=end)
}

impl Args {
    pub fn default_with_network(network: Network) -> Self {
        Self {
            network,
            ..Default::default()
        }
    }

    /// Parse CLI arguments supplementary to CLAP's native parsing.
    ///
    /// # Side Effects
    ///
    /// Sets cache.
    ///
    /// # Panics
    /// - If this method is ever called more than once on the same object.
    pub(crate) fn second_parse(&mut self) -> Result<(), CliArgsParseError> {
        for (flag, command) in [
            ("block-notify", &self.block_notify),
            ("tx-notify", &self.tx_notify),
            ("proposal-notify", &self.proposal_notify),
        ] {
            if let Some(command) = command {
                check_notify_command(command).map_err(|reason| {
                    CliArgsParseError::InvalidNotifyCommand {
                        flag,
                        command: command.clone(),
                        reason,
                    }
                })?;
            }
        }

        let network = self.network;
        let auto_consolidate = AutoConsolidationSettings::parse(
            &self.auto_consolidate,
            self.num_consolidation_inputs,
            network,
            self.accept_consolidation_lustrations,
        )
        .map_err(CliArgsParseError::InvalidConsolidationAddress)?;
        self.auto_consolidate_cache.set(auto_consolidate).unwrap();

        let proving_capability = self.derive_proving_capability()?;
        self.tx_proving_capability_cache
            .set(proving_capability)
            .expect("This function may only be called once.");

        let mining_address = match &self.mining_address {
            Some(addr) => match ReceivingAddress::from_bech32m(addr, network) {
                Ok(addr) => Some(addr),
                Err(_) => {
                    return Err(CliArgsParseError::InvalidMiningAddress(addr.to_owned()));
                }
            },
            None => None,
        };

        self.mining_address_cache.set(mining_address).expect(
            "Cache value may not be set if already set. Is this function being called twice?",
        );

        Ok(())
    }

    /// Indicates if all incoming peer connections are disallowed.
    pub(crate) fn disallow_all_incoming_peer_connections(&self) -> bool {
        self.max_num_peers.is_zero() || self.refuses_incoming()
    }

    /// Whether to accept no incoming connections at all.
    pub(crate) fn refuses_incoming(&self) -> bool {
        self.no_incoming || self.restrict_peers_to_list
    }

    /// Return the port that peer can connect on. None if incoming connections
    /// are disallowed.
    pub(crate) fn own_listen_port(&self) -> Option<u16> {
        if self.disallow_all_incoming_peer_connections() {
            None
        } else {
            Some(self.peer_port)
        }
    }

    /// Whether to engage in mining (composing or guessing or both)
    pub(crate) fn mine(&self) -> bool {
        self.guess || self.compose
    }

    pub(crate) fn proof_job_options(
        &self,
        job_priority: TritonVmJobPriority,
    ) -> TritonVmProofJobOptions {
        TritonVmProofJobOptions {
            job_priority,
            job_settings: ProverJobSettings::from(self),
            cancel_job_rx: None,
        }
    }

    /// Hashes, as a power of two, a peer must spend on a request to download
    /// this node's archival mutator set.
    pub fn archival_mutator_set_work(&self) -> u8 {
        let default = if self.network.use_mock_proof() { 0 } else { 26 };
        self.archival_mutator_set_work.unwrap_or(default)
    }

    /// Get the proving capability CLI argument or estimate it if it is not set.
    /// Cache the result so we don't estimate more than once.
    pub fn proving_capability(&self) -> TxProvingCapability {
        *self.tx_proving_capability_cache.get_or_init(|| {
            self.derive_proving_capability()
                .expect("Must have consistent proving capability")
        })
    }

    /// Check if block proposal should be accepted from this IP address.
    pub(crate) fn accept_block_proposal_from(
        &self,
        address: &Multiaddr,
    ) -> Result<(), BlockProposalRejectError> {
        if self.ignore_foreign_compositions {
            return Err(BlockProposalRejectError::IgnoreAllForeign);
        }
        if self.whitelisted_composers.is_empty() {
            return Ok(());
        }

        // A relayed address is that of the relay. Only use attributable IPs
        // here.
        let ip_address = crate::application::network::observed_ips::attributable_ip(address)
            .ok_or(BlockProposalRejectError::NotWhiteListed)?;

        let ip_address = match ip_address {
            IpAddr::V4(_) => ip_address,
            IpAddr::V6(v6) => match v6.to_ipv4() {
                Some(v4) => std::net::IpAddr::V4(v4),
                None => ip_address,
            },
        };
        if !self.whitelisted_composers.contains(&ip_address) {
            return Err(BlockProposalRejectError::NotWhiteListed);
        }

        Ok(())
    }

    /// creates a `TritonVmProofJobOptions` from cli args.
    pub fn as_proof_job_options(&self) -> TritonVmProofJobOptions {
        self.into()
    }

    /// Whether a fee clears the proof-collection floor for this many inputs.
    ///
    /// Charges zero-input transactions the one-input floor so as to not make
    /// them free.
    fn meets_pctx_fee_floor(&self, num_inputs: u32, tx_fee: NativeCurrencyAmount) -> bool {
        self.pctx_fee_floor(num_inputs)
            .is_some_and(|min_fee| tx_fee >= min_fee)
    }

    fn pctx_fee_floor(&self, num_inputs: u32) -> Option<NativeCurrencyAmount> {
        let floor = self
            .min_relay_pctx_fee_per_input
            .checked_scalar_mul(num_inputs.max(1));
        if floor.is_none() {
            error!("Multiplication overflowed in fee calculation. This should not happen.");
        }

        floor
    }

    /// Check if a link transaction pays enough fees to be relayed and accepted.
    ///
    /// It must clear a fraction of the proof-collection fee floor since a link
    /// is cheaper to upgrade than a proof collection.
    pub(crate) fn relay_link_transaction(
        &self,
        num_inputs: u64,
        tx_fee: NativeCurrencyAmount,
    ) -> bool {
        /// How much cheaper a link is to upgrade than a proof collection.
        const LINK_TX_FEE_FLOOR_DIVISOR: i128 = 4;

        let Ok(num_inputs) = u32::try_from(num_inputs) else {
            return false;
        };
        let Some(pctx_floor) = self.pctx_fee_floor(num_inputs) else {
            return false;
        };

        tx_fee >= NativeCurrencyAmount::from_nau(pctx_floor.to_nau() / LINK_TX_FEE_FLOOR_DIVISOR)
    }

    /// Check if a transaction should be inserted into the mempool and relayed
    /// to peers. Proofcollection-backed transactions that pay too small fees
    /// are not relayed.
    pub(crate) fn relay_transaction(
        &self,
        num_inputs: u64,
        tx_fee: NativeCurrencyAmount,
        proof_quality: TransactionProofQuality,
    ) -> bool {
        match proof_quality {
            TransactionProofQuality::ProofCollection => {
                if num_inputs > MAX_NUM_INPUTS_FOR_PC_BACKED_TXS {
                    return false;
                }

                let num_inputs: u32 = num_inputs
                    .try_into()
                    .expect("Already checked that number of inputs was not too high.");

                self.meets_pctx_fee_floor(num_inputs, tx_fee)
            }
            // For now, all single proof txs are relayed. A threshold value
            // could be set here too though.
            TransactionProofQuality::SingleProof => true,
        }
    }

    /// Generates the set of local addresses the node should bind to.
    ///
    /// This method expands [`Self::peer_listen_addr`] into a list of
    /// [`Multiaddr`] strings covering both TCP and QUIC transports.
    ///
    /// ### Protocol Expansion
    ///
    /// - If [`Self::peer_listen_addr`] is set to the unspecified address
    ///   (`::` or `0.0.0.0`), this returns addresses for **both** IPv4 and IPv6
    ///   interfaces to ensure maximum reachability.
    /// - For each IP, it generates a TCP multiaddr on
    ///   [`libp2p_tcp`](libp2p::tcp) and a QUIC-v1 multiaddr on
    ///   [`libp2p_quic`](libp2p::quic).
    ///
    /// This list specifically excludes [`Self::peer_port`] (Legacy TCP), as
    /// that port is managed by the legacy networking stack and should not be
    /// bound by the libp2p [`Swarm`](libp2p::Swarm).
    ///
    /// # Return Value
    ///
    /// A `Vec<Multiaddr>` in the format:
    /// - `/ip4/<addr>/tcp/<port>`
    /// - `/ip4/<addr>/udp/<port>/quic-v1`
    pub fn own_listen_addresses(&self) -> Vec<Multiaddr> {
        let mut addrs = Vec::new();

        // Determine if we need to expand "::" into both 0.0.0.0 and ::
        let ips = if self.peer_listen_addr.is_unspecified() {
            vec![
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            ]
        } else {
            vec![self.peer_listen_addr]
        };

        for ip in ips {
            // Add TCP Multiaddr
            let mut tcp_addr = Multiaddr::from(ip);
            tcp_addr.push(Protocol::Tcp(self.tcp_port));
            addrs.push(tcp_addr);

            // Add QUIC Multiaddr (QUIC runs over UDP)
            let mut quic_addr = Multiaddr::from(ip);
            quic_addr.push(Protocol::Udp(self.quic_port));
            quic_addr.push(Protocol::QuicV1);
            addrs.push(quic_addr);
        }

        addrs
    }

    /// List of publicly reachable Multiaddrs with embedded IPv{4,6} defined by
    /// the user.
    ///
    /// If non-empty, this list overrides libp2p's AutoNAT behaviour and informs
    /// libp2p of the external addresses this node is reachable on.
    pub(crate) fn own_public_addresses(&self) -> Vec<Multiaddr> {
        let mut addrs = Vec::new();

        for ip in &self.public_ips {
            // Add TCP Multiaddr
            let mut tcp_addr = Multiaddr::from(*ip);
            tcp_addr.push(Protocol::Tcp(self.tcp_port));
            addrs.push(tcp_addr);

            // Add QUIC Multiaddr (QUIC runs over UDP)
            let mut quic_addr = Multiaddr::from(*ip);
            quic_addr.push(Protocol::Udp(self.quic_port));
            quic_addr.push(Protocol::QuicV1);
            addrs.push(quic_addr);
        }

        addrs
    }

    /// The list of IPs banned from the CLI.
    ///
    /// This convenience function extracts the IPs from the `bans` argument
    /// which contains `Multiaddr`s, not IPs.
    pub fn banned_ips(&self) -> Vec<IpAddr> {
        self.bans
            .iter()
            .filter_map(|ma| {
                ma.iter().find_map(|protocol| match protocol {
                    Protocol::Ip4(ipv4_addr) => Some(IpAddr::V4(ipv4_addr)),
                    Protocol::Ip6(ipv6_addr) => Some(IpAddr::V6(ipv6_addr)),
                    _ => None,
                })
            })
            .collect()
    }

    /// Get the auto-consolidation setting.
    ///
    /// Cache should be set by [`Self::second_parse`].
    ///
    /// # Panics
    /// - If cache is not set, and an invalid address is given as consolidation
    ///   address.
    pub(crate) fn auto_consolidate(&self) -> AutoConsolidationSettings {
        self.auto_consolidate_cache
            .get_or_init(|| {
                AutoConsolidationSettings::parse(
                    &self.auto_consolidate,
                    self.num_consolidation_inputs,
                    self.network,
                    self.accept_consolidation_lustrations,
                )
                .expect("Must be able to parse auto consolidation setting")
            })
            .to_owned()
    }

    /// The address that all mining rewards should go to.
    ///
    /// If None is returned, the wallet must be probed to get an address for
    /// mining rewards.
    pub fn mining_address(&self) -> Option<ReceivingAddress> {
        self.mining_address_cache
            .get()
            .expect("Cache must be set before calling this method")
            .clone()
    }
}

impl From<&Args> for ProverJobSettings {
    fn from(cli: &Args) -> Self {
        let triton_vm_env_vars: TritonVmEnvVars = cli.triton_vm_env_vars.clone();
        ProverJobSettings::new(
            cli.max_log2_padded_height_for_proofs,
            cli.network,
            cli.proving_capability(),
            cli.proving_capability().into(),
            triton_vm_env_vars,
        )
    }
}

impl From<&Args> for TritonVmProofJobOptions {
    fn from(cli: &Args) -> Self {
        Self {
            job_priority: Default::default(),
            job_settings: ProverJobSettings::from(cli),
            cancel_job_rx: None,
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::net::Ipv6Addr;
    use std::ops::RangeBounds;

    use neptune_consensus::transaction::transaction_proof::TransactionProofType;
    use neptune_wallet::wallet_entropy::WalletEntropy;

    use super::*;
    use crate::application::config::parser::multiaddr::parse_to_multiaddr;

    #[test]
    fn whitelisted_composer_is_matched_by_its_own_ip_only() {
        let composer: IpAddr = "8.8.8.8".parse().unwrap();
        let args = Args {
            whitelisted_composers: vec![composer],
            ..Default::default()
        };
        let accepts = |address: &str| {
            args.accept_block_proposal_from(&address.parse::<Multiaddr>().unwrap())
                .is_ok()
        };

        assert!(accepts("/ip4/8.8.8.8/tcp/9798"));
        assert!(accepts("/ip6/::ffff:8.8.8.8/tcp/9798"));
        assert!(!accepts("/ip4/8.8.4.4/tcp/9798"));
        assert!(!accepts("/dns4/example.com/tcp/9798"));

        // Relayed through the composer, or the composer relayed: the address
        // names the relay, so neither is the composer.
        let relayed_through_composer = "/ip4/8.8.8.8/tcp/9798/p2p/\
            12D3KooWEyoppNCUx8Yx66oV9fJnriXwCcXwDDFYhYMzzJB8MVbz/p2p-circuit/p2p/\
            12D3KooWPjceQrSwdWXPyLLeABRXmuqt69Rg3sBYbU1Nft9HyQ6X";
        assert!(!accepts(relayed_through_composer));
        let composer_relayed = "/ip4/8.8.4.4/tcp/9798/p2p/\
            12D3KooWEyoppNCUx8Yx66oV9fJnriXwCcXwDDFYhYMzzJB8MVbz/p2p-circuit/p2p/\
            12D3KooWPjceQrSwdWXPyLLeABRXmuqt69Rg3sBYbU1Nft9HyQ6X";
        assert!(!accepts(composer_relayed));
    }

    // extra methods for tests.
    impl Args {
        pub(crate) fn proof_job_options_prooftype(
            &self,
            proof_type: TransactionProofType,
        ) -> TritonVmProofJobOptions {
            let mut options: TritonVmProofJobOptions = self.into();
            options.job_settings.set_proof_type(proof_type);
            options
        }

        pub(crate) fn proof_job_options_primitive_witness(&self) -> TritonVmProofJobOptions {
            self.proof_job_options_prooftype(TransactionProofType::PrimitiveWitness)
        }
    }

    #[test]
    fn blocks_only_conflicts_with_compose() {
        assert!(Args::try_parse_from(["neptune-core", "--blocks-only"]).is_ok());
        assert!(Args::try_parse_from(["neptune-core", "--blocks-only", "--compose"]).is_err());
    }

    #[test]
    fn default_args_test() {
        let default_args = Args::default();

        assert_eq!(1000, default_args.peer_tolerance);
        assert_eq!(10, default_args.max_num_peers);
        assert_eq!(9798, default_args.peer_port);
        assert_eq!(9799, default_args.rpc_port);
        assert_eq!(
            IpAddr::from(Ipv6Addr::UNSPECIFIED),
            default_args.peer_listen_addr
        );
        assert_eq!(1, default_args.max_num_compose_mergers.get());
        assert_eq!(
            NativeCurrencyAmount::coins_from_str("0.2").unwrap(),
            default_args.min_fee_per_swbf_leaf
        );
        assert_eq!(
            NativeCurrencyAmount::coins_from_str("0.1").unwrap(),
            default_args.min_fee_per_recomposition
        );
        assert_eq!(TxUpgradeFilter::match_all(), default_args.tx_upgrade_filter);
    }

    #[test]
    fn block_notify_is_a_flag() {
        let args =
            Args::try_parse_from(["neptune-core", "--block-notify", "notify.sh %s"]).unwrap();
        assert_eq!(Some("notify.sh %s".to_string()), args.block_notify);
    }

    #[test]
    fn block_notify_command_is_not_a_positional_argument() {
        assert!(Args::try_parse_from(["neptune-core", "notify.sh %s"]).is_err());
    }

    #[test]
    fn tx_notify_is_a_flag() {
        let args = Args::try_parse_from(["neptune-core", "--tx-notify", "notify.sh %s"]).unwrap();
        assert_eq!(Some("notify.sh %s".to_string()), args.tx_notify);
    }

    #[test]
    fn tx_notify_command_is_not_a_positional_argument() {
        assert!(Args::try_parse_from(["neptune-core", "notify.sh %s"]).is_err());
    }

    #[test]
    fn proposal_notify_is_a_flag() {
        let args =
            Args::try_parse_from(["neptune-core", "--proposal-notify", "notify.sh %s"]).unwrap();
        assert_eq!(Some("notify.sh %s".to_string()), args.proposal_notify);
    }

    #[test]
    fn proposal_notify_command_is_not_a_positional_argument() {
        assert!(Args::try_parse_from(["neptune-core", "notify.sh %s"]).is_err());
    }

    #[test]
    fn a_notify_command_whose_program_is_missing_is_refused_at_startup() {
        for flag in ["block-notify", "tx-notify", "proposal-notify"] {
            let mut args = Args::try_parse_from([
                "neptune-core".to_owned(),
                format!("--{flag}=/no/such/program %s"),
            ])
            .unwrap();
            assert!(matches!(
                args.second_parse(),
                Err(CliArgsParseError::InvalidNotifyCommand { flag: f, .. }) if f == flag
            ));
        }
    }

    #[test]
    fn max_peers_0_means_no_incoming_connections() {
        let args = Args {
            max_num_peers: 0,
            ..Default::default()
        };
        assert!(args.disallow_all_incoming_peer_connections());
    }

    #[test]
    fn cli_args_can_differ_about_proving_capability() {
        let a = Args {
            tx_proving_capability: Some(TxProvingCapability::ProofCollection),
            ..Default::default()
        };
        let b = Args {
            tx_proving_capability: Some(TxProvingCapability::SingleProof),
            ..Default::default()
        };
        assert_ne!(a.proving_capability(), b.proving_capability());
    }

    #[test]
    fn cli_args_default_network_agrees_with_enum_default() {
        assert_eq!(Args::default().network, Network::default());
    }

    #[test]
    fn relay_transaction_unit_test() {
        let cli = Args::default();
        assert!(
            !cli.relay_transaction(
                1,
                NativeCurrencyAmount::zero(),
                TransactionProofQuality::ProofCollection
            ),
            "proof-collection backed transaction not paying fee is not relayed"
        );
        assert!(
            cli.relay_transaction(
                1,
                NativeCurrencyAmount::coins(1),
                TransactionProofQuality::ProofCollection
            ),
            "proof-collection backed transaction paying a high fee is relayed"
        );
        assert!(
            cli.relay_transaction(
                1,
                NativeCurrencyAmount::coins(1),
                TransactionProofQuality::SingleProof
            ),
            "single-proof backed transaction paying a high fee is relayed"
        );
        assert!(
            !cli.relay_transaction(
                300,
                NativeCurrencyAmount::coins(1000),
                TransactionProofQuality::ProofCollection
            ),
            "proof-collection transaction with too many inputs is never relayed."
        );
        assert!(
            !cli.relay_transaction(
                u64::MAX,
                NativeCurrencyAmount::coins(1000),
                TransactionProofQuality::ProofCollection
            ),
            "No crash on overflow"
        );
    }

    #[test]
    fn test_parse_range() {
        macro_rules! assert_range_eq {
            ($left:expr, $right:expr) => {{
                let left = $left;
                let right = $right;
                assert_eq!(
                    left.start_bound(),
                    right.start_bound(),
                    "Range start values are not equal"
                );
                match (left.end_bound(), right.end_bound()) {
                    (std::ops::Bound::Excluded(a), std::ops::Bound::Included(b)) => {
                        assert_eq!(a, &(b + 1))
                    }
                    (std::ops::Bound::Included(a), std::ops::Bound::Excluded(b)) => {
                        assert_eq!(&(a + 1), b)
                    }
                    (a, b) => assert_eq!(a, b),
                }
            }};
        }

        assert_range_eq!(5u64..10, parse_range("5..10").unwrap());
        assert_range_eq!(5u64..=5, parse_range("5..=5").unwrap());
        assert_range_eq!(5u64..=10, parse_range("5..=10").unwrap());
        assert_range_eq!(0..10u64, parse_range("..10").unwrap());
        assert_range_eq!(0..=10u64, parse_range("..=10").unwrap());
        assert_range_eq!(5u64..=u64::MAX, parse_range("5..").unwrap());
        assert_range_eq!(0u64..=u64::MAX, parse_range("..").unwrap());

        assert_range_eq!(5u64..10, parse_range("5:10").unwrap());
        assert_range_eq!(5u64..=u64::MAX, parse_range("5:").unwrap());
        assert_range_eq!(0u64..10, parse_range(":10").unwrap());
        assert_range_eq!(0u64..=u64::MAX, parse_range(":").unwrap());
    }

    #[test]
    fn can_specify_ips_as_peers() {
        let mut cli = Args::default();

        let ipv4 = "139.162.193.206:9798".to_string();
        let ipv6 = "[2001:bc8:17c0:41e:46a8:42ff:fe22:e8e9]:9798".to_string();

        cli.peers.push(parse_to_multiaddr(&ipv4).unwrap());
        cli.peers.push(parse_to_multiaddr(&ipv6).unwrap());
    }

    #[test]
    fn can_specify_multiaddrs_as_peers() {
        let mut cli = Args::default();

        let ipv4 = "/ip4/8.8.8.8".to_string();
        let ipv4_udp_quic = "/ip4/8.8.4.4/udp/1337/quic-v1".to_string();

        cli.peers.push(parse_to_multiaddr(&ipv4).unwrap());
        cli.peers.push(parse_to_multiaddr(&ipv4_udp_quic).unwrap());
    }

    #[test]
    fn uses_mining_address_value() {
        let network = Network::Main;
        let devnet_address = WalletEntropy::devnet_wallet()
            .nth_generation_spending_key(0)
            .to_address();
        let devnet_address: ReceivingAddress = devnet_address.into();
        let devnet_address_str = devnet_address.to_display_bech32m(network).unwrap();

        let mut cli = Args::default_with_network(network);
        cli.mining_address = Some(devnet_address_str);
        cli.second_parse().unwrap();

        assert_eq!(devnet_address, cli.mining_address().unwrap());
    }
}
