use std::any::Any;
use std::collections::HashMap;
use std::collections::HashSet;
use std::collections::VecDeque;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;
use std::time::SystemTime;

use futures::prelude::*;
use itertools::Itertools;
use libp2p::swarm::behaviour::toggle::Toggle;
use libp2p::swarm::SwarmEvent;
use libp2p::Multiaddr;
use libp2p::PeerId;
use neptune_p2p::peer::handshake_data::HandshakeData;
use neptune_p2p::peer::ConnectionRefusedReason;
use neptune_p2p::peer::PeerMessage;
use neptune_p2p::peer::TransferConnectionStatus;
use neptune_primitives::network::Network;
use rand::seq::SliceRandom;
use rand::RngExt;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::application::loops::peer_loop::channel::MainToPeerTask;
use crate::application::loops::peer_loop::channel::PeerTaskToMain;
use crate::application::loops::peer_loop::PeerLoopHandler;
use crate::application::loops::peer_loop::PeerRefused;
use crate::application::network::address_book::AddressBook;
use crate::application::network::address_book::ADDRESS_BOOK_MAX_SIZE;
use crate::application::network::ban::BlackList;
use crate::application::network::bounce_reason::BounceReason;
use crate::application::network::bridge::bridge_libp2p_stream;
use crate::application::network::channel::NetworkActorCommand;
use crate::application::network::channel::NetworkEvent;
use crate::application::network::config::NetworkConfig;
use crate::application::network::gateway::GatewayEvent;
use crate::application::network::gateway::StreamGateway;
use crate::application::network::handshake::WireEncoding;
use crate::application::network::observed_ips::ip_of;
use crate::application::network::observed_ips::ObservedIps;
use crate::application::network::overview::NetworkOverview;
use crate::application::network::reachability::ReachabilityState;
use crate::application::network::source_limits::SourceLimits;
use crate::application::network::stack::NetworkStack;
use crate::application::network::stack::NEPTUNE_PROTOCOL_STR;
use crate::application::network::stack_event::NetworkStackEvent;
use crate::macros::fn_name;
use crate::macros::log_slow_scope;
use crate::state::GlobalStateLock;

/// Tracks the status of a relay reservation.
#[derive(Debug, Copy, Clone)]
enum RelayStatus {
    Waiting(libp2p::core::transport::ListenerId),
    Active(SystemTime, libp2p::core::transport::ListenerId),
    Closed(SystemTime),
}

impl RelayStatus {
    /// Set the status to `Active(now, listener_id)` if possible.
    ///
    /// Specifically, set the status to `Active` if previous status was
    ///  - `Waiting(listener_id)`, or
    ///  - `Active(previous_timestamp, listener_id)`.
    ///
    /// If the previous status was `Closed(_)`, do nothing.
    fn activate(&mut self) {
        match self {
            RelayStatus::Waiting(listener_id) | RelayStatus::Active(_, listener_id) => {
                let id = *listener_id;
                *self = RelayStatus::Active(SystemTime::now(), id);
            }
            RelayStatus::Closed(_) => {
                // Got `ReservationReqAccepted` message for a relay we already
                // closed. Could be flaky network conditions. Log warning and
                // ignore otherwise.
                tracing::warn!("Trying to activate reservation that was already closed.");
            }
        }
    }

    /// Fetch the listener ID, if any; otherwise `None`.
    fn listener_id(&self) -> Option<libp2p::core::transport::ListenerId> {
        match self {
            RelayStatus::Waiting(listener_id) => Some(*listener_id),
            RelayStatus::Active(_system_time, listener_id) => Some(*listener_id),
            RelayStatus::Closed(_system_time) => None,
        }
    }
}

/// The libp2p adapter for the Neptune network stack.
///
/// The [`NetworkActor`] serves as a specialized interface between the libp2p
/// network stack and the application's main loop. Unlike typical actor models,
/// this struct does not own the primary event loop; instead, it facilitates the
/// transition of libp2p-negotiated connections into the standard Neptune
/// protocol ecosystem. Specifically, it mediates establishment of a libp2p
/// stream which it then hijacks and passes to a freshly spawned peer loop.
///
/// ### Core Responsibilities:
///
/// 1. **Stack Interfacing**: It encapsulates the libp2p
///    [`Swarm`](libp2p::Swarm) and the
///    [`StreamGateway`] behaviour, shielding the rest of the application from
///    libp2p-specific complexities.
/// 2. **Stream Handoff**: Upon a successful [`GatewayEvent`], it extracts
///    the validated [`Stream`](libp2p::Stream) and passes it into a concrete
///    protocol handler.
/// 3. **Protocol Unified Logic**: It spawns the same peer loop used by the
///    legacy network stack. Consequently Neptune message handling remains
///    unified regardless of the transport layer.
///
/// ### Integration:
///
/// Because the main loop manages the lifecycle of the node, the
/// [`NetworkActor`] can be bypassed or run in parallel with legacy network
/// components. It acts as a "feeder" that produces verified peer connections
/// for the main loop to track or for dedicated tasks to manage.
pub(crate) struct NetworkActor {
    /// The [`Swarm`](libp2p::Swarm) driving the [`NetworkStack`], configured
    /// with the Neptune [`StreamGateway`].
    swarm: libp2p::Swarm<NetworkStack>,

    global_state_lock: GlobalStateLock,

    // Dependency Injection: The Actor holds these to give to new peer loops
    peer_to_main_loop_tx: mpsc::Sender<PeerTaskToMain>,
    main_to_peer_broadcast: tokio::sync::broadcast::Sender<MainToPeerTask>,

    // Channels for the Actor's own life
    command_rx: mpsc::Receiver<NetworkActorCommand>,
    command_tx: mpsc::Sender<NetworkActorCommand>,
    event_tx: mpsc::UnboundedSender<NetworkEvent>,

    /// Lookup table to find the current address of connected peers or how long
    /// they have been connected for.
    active_connections:
        HashMap<PeerId, (SystemTime, HashMap<libp2p::swarm::ConnectionId, Multiaddr>)>,

    /// Where each peer was observed connecting from.
    observed_ips: ObservedIps,

    /// Peers with whom the connection was upgraded to the consensus peer loop.
    upgraded_peers: Arc<Mutex<HashSet<PeerId>>>,

    /// Dictionary to find peer metadata, connected or not.
    address_book: AddressBook,

    /// Tracks which peers are going to hold a reservation for us, currently
    /// holding one for us, or closed the reservation for us abruptly, along
    /// with timestamps and the listener id (which we need to stop listening).
    relays: HashMap<PeerId, RelayStatus>,

    /// Tracks active local listeners (open ports). These IDs represent local
    /// sockets bound to the NIC.
    active_listeners: Vec<libp2p::core::transport::ListenerId>,

    /// Curated list of banned IPs.
    black_list: BlackList,

    /// Peer addresses passed through CLI.
    ///
    /// This dictionary maps addresses (specified in CLI arguments) to
    ///  - `StickyPeer::None` by default;
    ///  - `StickyPeer::Dialing { since, attempt }` when a connection attempt is
    ///    on-going and has been since `since_timestamp`;
    ///  - `StickyPeer::Connected(peer_id)` when a connection was established.
    sticky_peers: HashMap<Multiaddr, StickyPeer>,

    /// Addresses dialed on request of the operator, until the dial succeeds
    /// or fails.
    pending_manual_dials: HashSet<Multiaddr>,

    /// Connected peers that run a relay server, as reported through Identify.
    relay_servers: HashSet<PeerId>,

    /// Limits the total number of connections.
    max_num_peers: usize,

    /// Tracks the state in regards to whether we are publicly reachable or our
    /// strategy for becoming publicly reachable.
    reachability_state: ReachabilityState,

    /// Counts panics caught while polling the swarm, so that a panic that
    /// repeats on every poll shuts the actor down instead of spinning.
    swarm_panics: PanicBreaker,

    /// Tracks which protocols this node actually supports, as reported to other
    /// peers in Identify.
    active_protocols: Option<HashSet<libp2p::StreamProtocol>>,

    /// Whether to inform the swarm about new potential external addresses.
    ///
    /// During normal libp2p operations, new incoming connections inform the
    /// swarm about the external addresses on which the node was dialed. If set,
    /// this information is allowed.
    accept_new_external_addresses: bool,

    /// Hold a relay reservation even though reachability does not call for
    /// one. Tests have no NAT to put the node behind.
    #[cfg(test)]
    force_relay_reservation: bool,

    /// Whether peers may be reached at loopback and private addresses.
    ///
    /// Only used on the regtest network since on that network, multiple nodes
    /// are spun up on the same machine, for testing purposes.
    accepts_local_addresses: bool,
}

/// Helper struct encapsulating all channels for the [`NetworkActor`].
///
/// Avoids triggering #[warn(clippy::too_many_arguments)]. Also reduces
/// boilerplate.
pub(crate) struct NetworkActorChannels {
    peer_to_main_loop_tx: mpsc::Sender<PeerTaskToMain>,
    main_to_peer_broadcast: tokio::sync::broadcast::Sender<MainToPeerTask>,
    command_rx: mpsc::Receiver<NetworkActorCommand>,
    command_tx: mpsc::Sender<NetworkActorCommand>,
    event_tx: mpsc::UnboundedSender<NetworkEvent>,
}

impl NetworkActorChannels {
    /// Set up the channels for the [`NetworkActor`].
    ///
    /// Takes two channels that already exist: these are the channels between
    /// the main loop and the peer loop (either direction). The [`NetworkActor`]
    /// feeds a clone and a subscription to these to the peer loop whenever it
    /// spawns one.
    ///
    /// This function also generates two more channels; these are for the main
    /// loop and the [`NetworkActor`] to communicate between each other.
    ///
    /// # Parameters
    ///
    ///  - `mpsc::Sender<PeerTaskToMain>` -- the sender channel for the peer
    ///    loop to send messages to the main loop.
    ///  - `broadcast::Sender<MainToPeerTask>` -- the receiver channel for the
    ///    peer loop to receive messages from the main loop.
    ///
    /// # Return Value
    ///
    /// A tuple consisting of:
    ///
    ///  - `Self` -- the [`NetworkActorChannels`] object to be passed on to the
    ///    constructor for [`NetworkActor`].
    ///  - `mpsc::Sender<NetworkActorCommand>` -- the sender channel for the
    ///    main loop to send messages (commands) to the [`NetworkActor`].
    ///  - `mpsc::UnboundedReceiver<NetworkEvent>` -- the receiver channel for
    ///    the main loop to receive notifications from the [`NetworkActor`]
    ///    (notifications of events). Unbounded, such that the actor never
    ///    waits on the main loop, which itself waits on the actor when the
    ///    command channel is full.
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// use tokio::sync::broadcast;
    /// use tokio::sync::mpsc;
    ///
    /// use crate::application::loops::peer_loop::channel::PeerTaskToMain;
    /// use crate::application::loops::peer_loop::channel::MainToPeerTask;
    /// use crate::application::network::actor::NetworkActorChannels;
    ///
    /// // Construct the broadcast channel to communicate from the main task to
    /// // peer tasks
    /// let (main_to_peer_broadcast_tx, _main_to_peer_broadcast_rx) =
    ///     broadcast::channel::<MainToPeerTask>(1000);
    ///
    /// // Add the MPSC (multi-producer, single consumer) channel for
    /// // peer-task-to-main communication
    /// let (peer_task_to_main_tx, peer_task_to_main_rx) =
    ///     mpsc::channel::<PeerTaskToMain>(1000);
    ///
    /// // Construct the channels for the `NetworkActor`
    /// let (channels, network_command_tx, network_event_rx) = NetworkActorChannels::setup(
    ///     peer_task_to_main_tx.clone(),
    ///     main_to_peer_broadcast_tx.clone(),
    /// );
    /// ```
    ///
    /// (Note that the doctest cannor run because message types `PeerTaskToMain`
    /// and `MainToPeerTask`, not to mention this constructor, are private.)
    pub(crate) fn setup(
        peer_to_main_loop_tx: mpsc::Sender<PeerTaskToMain>,
        main_to_peer_broadcast: tokio::sync::broadcast::Sender<MainToPeerTask>,
    ) -> (
        Self,
        mpsc::Sender<NetworkActorCommand>,
        mpsc::UnboundedReceiver<NetworkEvent>,
    ) {
        let (network_command_tx, network_command_rx) = mpsc::channel(100);
        let (network_event_tx, network_event_rx) = mpsc::unbounded_channel();

        let channels = Self {
            peer_to_main_loop_tx,
            main_to_peer_broadcast,
            command_rx: network_command_rx,
            command_tx: network_command_tx.clone(),
            event_tx: network_event_tx,
        };

        (channels, network_command_tx, network_event_rx)
    }
}

#[derive(Debug, Clone)]
enum StickyPeer {
    None,
    Dialing {
        since: SystemTime,
        num_attempts: u32,
    },
    Connected(PeerId),
}

impl NetworkActor {
    /// Whether to keep the Actor's event loop running (true) or to shut it down
    /// gracefully (false).
    const KEEP_ALIVE: bool = true;

    /// How long relay reservations (proxy addresses) last.
    ///
    /// Relay clients renew after three quarters of this duration, so the
    /// last quarter is the margin between a renewal being sent and the old
    /// reservation expiring on the server. libp2p-relay 0.22.0 panics on the
    /// server if a renewal is accepted after the old reservation expired, so
    /// this margin must be long enough to cover a slow accept. One hour, the
    /// libp2p default, gives a fifteen-minute margin.
    const RELAY_RESERVATION_DURATION: Duration = Duration::from_secs(60 * 60);

    /// Sliding window over which panics caught while polling the swarm are
    /// counted.
    const SWARM_PANIC_WINDOW: Duration = Duration::from_secs(60);

    /// Number of panics tolerated within [`Self::SWARM_PANIC_WINDOW`] before
    /// the actor gives up.
    ///
    /// A panic that repeats on every poll arrives hundreds of times per
    /// second, so this still trips within a fraction of a second. A peer
    /// that provokes panics on purpose needs one relay reservation per
    /// panic, and can hold at most four per IP address.
    const MAX_SWARM_PANICS_PER_WINDOW: usize = 30;

    /// How long before we are allowed to re-initiate a relay to replace the
    /// failed one.
    const RELAY_COOLDOWN_PERIOD: Duration = Duration::from_secs(10);

    /// Number of relay reservations a NATted node holds at most.
    const MAX_RELAYS: usize = 5;

    /// The Kademlia protocol for the given network, e.g.
    /// `/neptune/main/kad/1.0.0`. Naming the network keeps the DHTs of
    /// different networks apart, so that nodes only discover peers on their
    /// own network.
    fn kademlia_protocol(network: Network) -> libp2p::StreamProtocol {
        libp2p::StreamProtocol::try_from_owned(format!("{NEPTUNE_PROTOCOL_STR}{network}/kad/1.0.0"))
            .expect("network names form valid protocol names")
    }

    /// Initialize a new libp2p Actor.
    ///
    /// This constructor sets up the underlying libp2p Swarm with TCP transport,
    /// Noise encryption, and Yamux multiplexing, alongside the StreamGateway
    /// for handing off control over bidirectional streams to peer loops.
    pub fn new(
        local_key: libp2p::identity::Keypair,
        channels: NetworkActorChannels,
        global_state_lock: GlobalStateLock,
        config: NetworkConfig,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let NetworkActorChannels {
            peer_to_main_loop_tx,
            main_to_peer_broadcast,
            command_rx,
            command_tx,
            event_tx,
        } = channels;

        // Create the Identify config (required for the NetworkStack)
        let network = global_state_lock.cli().network;
        let protocol_version = Self::protocol_version(network);
        let identify_config = libp2p::identify::Config::new(protocol_version, local_key.public())
            .with_agent_version(format!("neptune-cash/{}", env!("CARGO_PKG_VERSION")))
            // pro-actively tell peers about new (sub-)addresses
            .with_push_listen_addr_updates(true)
            // Needed for hole-punching
            .with_hide_listen_addrs(false)
            .with_interval(std::time::Duration::from_secs(300));

        // Configure Ping.
        let ping_config = libp2p::ping::Config::new()
            .with_interval(std::time::Duration::from_secs(9)) // Ping every 9s
            .with_timeout(std::time::Duration::from_secs(32)); // 32s until we give up

        // Configure connection limits
        let max_num_peers = config.max_num_peers;

        // well above the peer limit, since it only matters under a flood.
        let max_pending_incoming = u32::try_from(max_num_peers * 2 + 4).unwrap_or(u32::MAX);

        // Physical connections are bounded too, since a peer is only counter
        // once in `active_connections` however many connections it holds.
        // A peer legitimately has a relayed and a direct connection while a
        // hole punch completes, so at least two per peer should be accepted.
        let max_established_per_peer = 3;
        let source_limits = config.source_limits;

        // Configure autoNAT.
        let neuter_autonat =
            !config.external_addresses().is_empty() || global_state_lock.cli().refuses_incoming();

        let mut autonat_config = libp2p::autonat::Config::default();
        if config.network.is_reg_test() {
            // Flag `only_global_ips` determines whether to ignore
            // addresses reported by peers when those addresses are
            // local, e.g., 192.168.0.15. On main net we cannot use
            // these addresses for anything so we might as well ignore
            // them.
            // On regtest however, the entire network is local and we
            // want to pretend that it's not. In other words, we still
            // want to trigger all usual actions and sequences for the
            // purpose of testing them. Therefore, on regtest we do not
            // ignore local IPs.
            autonat_config.only_global_ips = false;
        }
        if neuter_autonat {
            const TEN_THOUSAND_DAYS: Duration = Duration::from_hours(24 * 10_000);
            autonat_config.boot_delay = TEN_THOUSAND_DAYS;
        }

        // Configure yamux (stream multiplexer)
        let yamux_tuner = || {
            let mut cfg = libp2p::yamux::Config::default();
            cfg.set_max_num_streams(256); // reduced from 8192; still plenty
            cfg
        };

        // Configure relay server
        let relay_server_enabled = config.relay_server;
        let relay_server_config = libp2p::relay::Config {
            // # sub-addresses
            max_reservations: 128,
            // # active connections
            max_circuits: 16,
            // reservations are renewed by the client; see the constant's doc
            reservation_duration: Self::RELAY_RESERVATION_DURATION,
            ..Default::default()
        };

        let max_established_incoming = if relay_server_enabled {
            let max_reservations =
                u32::try_from(relay_server_config.max_reservations).unwrap_or(u32::MAX);
            max_pending_incoming.saturating_add(max_reservations)
        } else {
            max_pending_incoming
        };

        // Configure Kademlia
        // The default 16 KiB packet limit rejects most FIND_NODE responses:
        // peers behind relays accumulate many circuit addresses, and observed
        // responses on mainnet reach 50 KB.
        let mut kad_config = libp2p::kad::Config::new(Self::kademlia_protocol(network));
        kad_config.set_max_packet_size(256 * 1024);

        // Store no records from peers. Kademlia serves peer discovery only.
        kad_config.set_record_filtering(libp2p::kad::StoreInserts::FilterBoth);

        // Build Swarm
        let upgraded_peers = Arc::new(Mutex::new(HashSet::new()));
        let upgraded_peers_clone = upgraded_peers.clone();
        let mut swarm = libp2p::SwarmBuilder::with_existing_identity(local_key)
            .with_tokio()
            // Prefer post-quantum key exchange through TLS 1.3. Fallback to
            // Noise.
            // TODO: Get rid of Noise after activation of hardfork-delta?
            .with_tcp(
                libp2p::tcp::Config::default(),
                (libp2p::tls::Config::new, libp2p::noise::Config::new),
                yamux_tuner,
            )?
            .with_quic()
            .with_relay_client(
                (libp2p::tls::Config::new, libp2p::noise::Config::new),
                yamux_tuner,
            )?
            .with_behaviour(|key, relay_client| {
                let local_peer_id = key.public().to_peer_id();

                let relay_server =
                    Toggle::from(relay_server_enabled.then(|| {
                        libp2p::relay::Behaviour::new(local_peer_id, relay_server_config)
                    }));

                let store = libp2p::kad::store::MemoryStore::new(local_peer_id);
                let mut kademlia =
                    libp2p::kad::Behaviour::with_config(local_peer_id, store, kad_config);
                let kademlia_mode = if global_state_lock.cli().refuses_incoming() {
                    libp2p::kad::Mode::Client
                } else {
                    libp2p::kad::Mode::Server
                };
                kademlia.set_mode(Some(kademlia_mode));

                let upnp = libp2p::upnp::tokio::Behaviour::default();

                NetworkStack {
                    connection_limits: libp2p::connection_limits::Behaviour::new(
                        libp2p::connection_limits::ConnectionLimits::default()
                            .with_max_pending_incoming(Some(max_pending_incoming))
                            .with_max_established_incoming(Some(max_established_incoming))
                            .with_max_established_per_peer(Some(max_established_per_peer)),
                    ),
                    source_limits: SourceLimits::new(source_limits),
                    ping: libp2p::ping::Behaviour::new(ping_config),
                    identify: libp2p::identify::Behaviour::new(identify_config),
                    upnp,
                    autonat: libp2p::autonat::Behaviour::new(local_peer_id, autonat_config),
                    relay_server,
                    relay_client,
                    dcutr: libp2p::dcutr::Behaviour::new(local_peer_id),
                    kademlia,
                    gateway: StreamGateway::new(
                        global_state_lock.clone(),
                        upgraded_peers_clone,
                        local_peer_id,
                    ),
                }
            })?
            // A connection without a stream to the peer loop is closed after
            // this long. Long enough for a peer we have no peer-loop slot for
            // to query Kademlia; short enough that a flood holds its
            // connection slots briefly.
            .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
            .build();

        for external_address in config.external_addresses() {
            swarm.add_external_address(external_address);
        }

        // Load or build address book
        let address_book_file = config.address_book_file();
        let address_book =
            AddressBook::load_or_new(network, &address_book_file).unwrap_or_else(|e| {
                // If loading fails, assume address book is corrupted; just make
                // a new one.
                tracing::warn!(
                    "Failed to load address book from '{}': {e}.",
                    address_book_file.to_string_lossy()
                );
                AddressBook::new_empty(network, address_book_file)
            });

        // Load or build black list
        let black_list_file = config.blacklist_file();
        let black_list = BlackList::load_or_new(&black_list_file)
            .unwrap_or_else(|e| {
                tracing::warn!(
                    "Failed to load blacklist from '{}': {e}.",
                    black_list_file.to_string_lossy()
                );
                BlackList::new(black_list_file)
            })
            .with_ephemeral_bans(config.banned_ips());

        let sticky_peers = config
            .sticky_peers
            .iter()
            .map(|ma| (ma.clone(), StickyPeer::None))
            .collect();

        let reachability_state = config
            .external_addresses()
            .first()
            .cloned()
            .map(ReachabilityState::Public)
            .unwrap_or_default();

        Ok(Self {
            swarm,
            peer_to_main_loop_tx,
            main_to_peer_broadcast,
            command_rx,
            command_tx,
            event_tx,
            global_state_lock,
            active_connections: HashMap::new(),
            observed_ips: ObservedIps::default(),
            address_book,
            relays: HashMap::new(),
            active_listeners: vec![],
            black_list,
            sticky_peers,
            pending_manual_dials: HashSet::new(),
            relay_servers: HashSet::new(),
            max_num_peers,
            upgraded_peers,
            reachability_state,
            swarm_panics: PanicBreaker::new(
                Self::SWARM_PANIC_WINDOW,
                Self::MAX_SWARM_PANICS_PER_WINDOW,
            ),
            active_protocols: None,
            accept_new_external_addresses: !neuter_autonat,
            #[cfg(test)]
            force_relay_reservation: false,
            accepts_local_addresses: config.network.is_reg_test(),
        })
    }

    pub(crate) fn protocol_version(network: Network) -> String {
        format!("{NEPTUNE_PROTOCOL_STR}-{network}")
    }

    /// Start listening for incoming libp2p connections.
    ///
    /// This informs the underlying Swarm to bind to the provided [`Multiaddr`].
    /// Incoming connections will automatically undergo the handshake defined in
    /// the [`StreamGateway`].
    fn listen(&mut self, addr: Multiaddr) -> Result<(), libp2p::TransportError<std::io::Error>> {
        match self.swarm.listen_on(addr.clone()) {
            Ok(listener_id) => {
                tracing::debug!(%addr, %listener_id, "libp2p stack listening.");
                // Keeping track of listeners allows for a graceful shutdown: by
                // explicitly removing them at shutdown time, we trigger the
                // UPnP behavior to send 'DeletePortMapping' requests to
                // politely ask for those port mappings to be closed.
                self.active_listeners.push(listener_id);
                Ok(())
            }
            Err(e) => {
                tracing::error!("Failed to listen on {}: {}", addr, e);
                Err(e)
            }
        }
    }
    /// Fetch a list of suitable peers from the address book and dial them.
    pub(crate) fn dial_initial_peers(&mut self) {
        // Sticky peers are not dialed here.
        if self.global_state_lock.cli().restrict_peers_to_list {
            return;
        }

        let initial_peers = self
            .address_book
            .select_initial_peers(10)
            .into_iter()
            .filter(|address| self.accepts_local_addresses || !Self::is_local_address(address))
            .collect_vec();
        tracing::debug!("Dialing {} initial peers.", initial_peers.len());
        for address in initial_peers {
            if let Err(e) = self.dial(address.clone()) {
                tracing::warn!("Failed to dial initial peer {}: {e}", address.to_string());
                continue;
            }
            tracing::debug!("Dialed initial peer {}.", address.to_string());
        }
    }

    /// The event loop for the Network Actor.
    ///
    /// Drives the libp2p Swarm and handles incoming connection handshakes.
    ///
    /// Includes a 10-second 'Check Relay Reservations' heartbeat. NATted nodes
    /// continuously ask their peers to reserve a relay slot in order to be
    /// reachable. (After establishing the relayed connection, that connection
    /// will automatically upgrade through DCUtR or "hole punching"; the relay
    /// reservation merely serves to enable this coordination.) These slots are
    /// short-lived. To remain reachable, NATted nodes must pro-actively reserve
    /// new slots before the old ones expire.
    ///
    /// Includes a 10-minute 'Crawl Refresh' heartbeat. This heartbeat ensures
    /// that even if we become isolated, we proactively reach out to re-verify
    /// our  'one-hop' neighbors and discover new nodes that have joined the
    /// network since our last update.
    pub(crate) async fn run(mut self) -> Result<(), ActorError> {
        // Timer for renewing relays.
        let mut check_relay_reservations = tokio::time::interval(Duration::from_secs(10));

        // Timer for reporting on Kademlia DHT health.
        let mut kademlia_report_health = tokio::time::interval(Duration::from_secs(5));

        // Timer for refreshing the Kademlia crawl.
        let mut refresh_kademlia_crawl = tokio::time::interval_at(
            Instant::now() + Duration::from_secs(7),
            Duration::from_mins(3),
        );

        // Timer for checking that we are still connected to sticky peers.
        let mut check_sticky_peers = tokio::time::interval(Duration::from_secs(30));

        loop {
            // External addresses change both through swarm events and through
            // direct calls that emit no event, so re-check on every turn.
            self.update_relay_server_status();

            tokio::select! {
                // Handle libp2p Swarm Events.
                //
                // A panic anywhere in the libp2p behaviours would otherwise
                // unwind this task and silently take all libp2p connectivity
                // with it. Don't allow unbounded, repeated panics though.
                polled = AssertUnwindSafe(self.swarm.select_next_some()).catch_unwind() => {
                    let outcome = match polled {
                        Ok(event) => std::panic::catch_unwind(AssertUnwindSafe(|| {
                            self.handle_swarm_event(event);
                        })),
                        Err(panic) => Err(panic),
                    };
                    if let Err(panic) = outcome {
                        self.on_swarm_panic(panic.as_ref())?;
                    }
                }

                // Handle Commands from the Main Loop destined for the Actor (so
                // not for peer loops), such as dialing a Multiaddress.
                maybe_cmd = self.command_rx.recv() => {
                    match maybe_cmd {
                        Some(cmd) => {
                            if self.handle_command(cmd).await? != Self::KEEP_ALIVE {
                                break;
                            }
                        },
                        None => {
                            // The sender was dropped. Shutdown time!
                            tracing::warn!("Sender (controlled by main loop) was dropped; initiating irregular shut down of NetworkActor.");
                            return Err(ActorError::ChannelClosed);
                        }
                    }
                }

                // Renew about-to-expire relay reservations (if any).
                _ = check_relay_reservations.tick() => {
                    self.check_relays_reservations();
                }

                // Re-launch a crawl with Kademlia
                _ = refresh_kademlia_crawl.tick() => {
                    if self.global_state_lock.cli().restrict_peers_to_list {
                        continue;
                    }

                    // Trigger the "One-Hop" crawl we documented earlier.
                    // Asks our current neighbors: "Who is new in the network?"
                    if let Err(e) = self.swarm.behaviour_mut().kademlia.bootstrap() {
                        tracing::warn!("Crawl refresh skipped: No known peers to ask. {:?}", e);
                        self.dial_initial_peers();
                    } else {
                        tracing::debug!("Starting periodic network crawl to maintain connectivity ...");
                    }
                }

                // Report on Kademlia DHT health
                _ = kademlia_report_health.tick() => {
                    self.check_dht_health();
                }

                // Check sticky peers.
                _ = check_sticky_peers.tick() => {
                    self.swarm.behaviour_mut().source_limits.prune();


                    // Determine which sticky peers to re-dial. A peer that
                    // keeps failing is retried with exponential back-off,
                    // up to one hour.
                    let mut dials = vec![];
                    for (multiaddr, sticky_peer) in &mut self.sticky_peers {
                        let now = SystemTime::now();
                        match sticky_peer.clone() {
                            StickyPeer::None => {
                                *sticky_peer = StickyPeer::Dialing { since: now, num_attempts: 0 };
                                dials.push(multiaddr.clone());
                            }
                            StickyPeer::Dialing { since, num_attempts } => {
                                let wait = (Duration::from_mins(2) * 2u32.pow(std::cmp::min(num_attempts, 5)))
                                    .min(Duration::from_hours(1));
                                if now.duration_since(since).ok().is_some_and(|duration| duration > wait) {
                                    tracing::debug!(%multiaddr, num_attempts, "Sticky peer not connected; dialing again.");
                                    *sticky_peer = StickyPeer::Dialing { since: now, num_attempts: num_attempts + 1 };
                                    dials.push(multiaddr.clone());
                                }
                            }
                            StickyPeer::Connected(peer_id) => {
                                // Verify that the peer id is connected, and if
                                // not, re-dial.
                                if !self.active_connections.contains_key(&peer_id) {
                                    tracing::warn!(%peer_id, %multiaddr, "Sticky peer disconnected; attempting to re-establish connection..");
                                    *sticky_peer = StickyPeer::Dialing { since: now, num_attempts: 0 };
                                    dials.push(multiaddr.clone());
                                }
                            }
                        }
                    }

                    // If we are not connected to anyone, and if there are not
                    // sticky peers, then dial initial peers from address book.
                    if self.sticky_peers.is_empty() && self.active_connections.is_empty() {
                        dials.extend(
                            self.address_book
                                .select_initial_peers(3)
                                .into_iter()
                                .filter(|address| self.accepts_local_addresses || !Self::is_local_address(address)),
                        );
                    }

                    // Issue dial commands.
                    for dial in dials {
                        if let Err(e) = self.dial(dial.clone()) {
                            tracing::warn!(%dial, "Could not dial peer: {e}.");
                        }
                    }
                }
            }
        }

        Ok(())
    }

    /// Instructs the swarm to dial an address, but only if it passes a filter.
    /// Dial the address exactly as given.
    ///
    /// Addresses learned from the network, as opposed to those the operator
    /// asked for, should be checked with [`Self::is_local_address`] first so
    /// that a peer's loopback address is not mistaken for a way to reach it.
    fn dial(&mut self, address: Multiaddr) -> Result<(), libp2p::swarm::DialError> {
        self.swarm.dial(address)
    }

    /// Whether an address points to this machine rather than to a remote
    /// peer.
    fn is_local_address(address: &Multiaddr) -> bool {
        let addr_str = address.to_string();
        addr_str.contains("127.0.0.1") || addr_str.contains("::1") || addr_str.contains("/lan/")
    }

    /// Record a panic caught while polling or handling the swarm.
    ///
    /// Returns an error once panics repeat too quickly, which shuts the actor
    /// down (and, through the main loop, the node).
    fn on_swarm_panic(&mut self, panic: &(dyn Any + Send)) -> Result<(), ActorError> {
        let message = panic_message(panic);
        if self.swarm_panics.record(std::time::Instant::now()) {
            tracing::error!(
                "Caught panic in libp2p swarm: {message}. \
                 Panics are repeating too quickly; shutting down network actor."
            );
            return Err(ActorError::RepeatedPanics);
        }

        tracing::error!("Caught panic in libp2p swarm: {message}. Continuing.");
        Ok(())
    }

    /// Handle an event coming from the libp2p Swarm.
    fn handle_swarm_event(&mut self, event: SwarmEvent<NetworkStackEvent>) {
        match event {
            // An event from our own network stack bubbles up.
            SwarmEvent::Behaviour(network_stack_event) => {
                match network_stack_event {
                    NetworkStackEvent::Ping(ping_event) => {
                        self.handle_ping_event(*ping_event);
                    }
                    NetworkStackEvent::Identify(identify_event) => {
                        self.handle_identify_event(*identify_event);
                    }
                    NetworkStackEvent::Upnp(upnp_event) => {
                        self.handle_upnp_event(*upnp_event);
                    }
                    NetworkStackEvent::AutoNat(auto_nat_event) => {
                        self.handle_autonat_event(*auto_nat_event);
                    }
                    NetworkStackEvent::RelayServer(relay_server_event) => {
                        self.handle_relay_server_event(*relay_server_event);
                    }
                    NetworkStackEvent::RelayClient(relay_client_event) => {
                        self.handle_relay_client_event(*relay_client_event);
                    }
                    NetworkStackEvent::Dcutr(dcutr_event) => {
                        self.handle_dcutr_event(*dcutr_event);
                    }
                    NetworkStackEvent::Kademlia(kademlia_event) => {
                        self.handle_kademlia_event(*kademlia_event);
                    }

                    // StreamGateway successfully hijacked a stream.
                    NetworkStackEvent::StreamGateway(gateway_event) => {
                        self.handle_stream_gateway_event(*gateway_event);
                    }
                }
            }

            SwarmEvent::NewListenAddr { address, .. } => {
                // Filter out loopback addresses. Not valid listen addresses.
                let is_loopback = address.iter().any(|p| match p {
                    libp2p::multiaddr::Protocol::Ip4(ip) => ip.is_loopback(),
                    libp2p::multiaddr::Protocol::Ip6(ip) => ip.is_loopback(),
                    _ => false,
                });
                if is_loopback {
                    return;
                }

                // Reject multi-hop circuits.
                let is_multihop = address
                    .iter()
                    .filter(|p| matches!(p, libp2p::multiaddr::Protocol::P2pCircuit))
                    .count()
                    > 1;
                if is_multihop {
                    tracing::trace!(
                        "Rejecting multi-hop listen address {address} because multi-hop."
                    );
                    return;
                }

                tracing::debug!("Node is listening on {:?}", address);

                // If the address is a circuit address, tell the swarm we are
                // listening there and tell Kademlia that we live there.
                // We do not want to wait until `ExternalAddrConfirmed` because
                // we want to react quickly.
                let is_circuit = address
                    .iter()
                    .any(|p| matches!(p, libp2p::multiaddr::Protocol::P2pCircuit));
                if is_circuit {
                    self.add_external_address(address.clone());

                    // Once relayed, we can act as a Kademlia Server
                    self.swarm
                        .behaviour_mut()
                        .kademlia
                        .set_mode(Some(libp2p::kad::Mode::Server));
                    tracing::debug!("Connectivity established via relay.");
                }
            }

            // The packet made it across the network and back.
            SwarmEvent::ExternalAddrConfirmed { address } => {
                self.add_external_address(address.clone());

                // If the address is a circuit address, modify state
                // accordingly.
                // The reason why this state update does not live in
                // `handle_relay_client_event` is because there may be silent
                // failures in between the events triggered there (which
                // indicate protocol success) and this event (which indicates
                // transport success). This success event is the final boss
                // that trumps all predecessors.
                // The reason why this state update does not live in the handler
                // for `NewListenAddr` is because we want *certainty* before
                // updating the state machine. We get an early but fallible
                // indication of success from `NewListenAddr`.
                let is_circuit = address
                    .iter()
                    .any(|p| matches!(p, libp2p::multiaddr::Protocol::P2pCircuit));
                if is_circuit {
                    self.reachability_state
                        .handle_relay_confirmed(address.clone());
                }
            }

            SwarmEvent::ExpiredListenAddr { address, .. } => {
                // Quit announcing to the rest of the world that we are
                // reachable here; we are not.
                self.swarm.remove_external_address(&address);
            }

            // Handle failed outgoing dials.
            //
            // 1. If the dial was `Denied`, it's just our Diversity Policy
            //    preventing redundant connections.
            // 2. If it's a real error, we mark the peer as unreliable, ensuring
            //    that future 'one-hop' searches are only using high-quality
            //    leads, keeping the Neptune Cash network healthy and fast.
            SwarmEvent::OutgoingConnectionError {
                peer_id: Some(peer_id),
                error,
                ..
            } => {
                match error {
                    // Bouncer says, "We're already talking to this PeerID!"
                    libp2p::swarm::DialError::Denied { .. } => {
                        tracing::debug!(peer = %peer_id, "Dial vetoed: Already have a diverse connection to this peer.");
                    }
                    // Actual network/transport failures
                    _ => {
                        tracing::trace!(peer = %peer_id, %error, "Dial failed, updating address book.");
                        if self.address_book.bump_fail_count(peer_id) > 5 {
                            tracing::debug!("Connection attempts exceed threshold, removing peer from Kademlia.");

                            // Help Kademlia realize this peer is unreliable
                            self.swarm.behaviour_mut().kademlia.remove_peer(&peer_id);
                        }
                    }
                }
            }

            SwarmEvent::OutgoingConnectionError {
                peer_id: None,
                error: libp2p::swarm::DialError::Transport(failures),
                ..
            } => {
                for (address, error) in failures {
                    self.pending_manual_dials.remove(&address);
                    if matches!(
                        self.sticky_peers.get(&address),
                        Some(StickyPeer::Dialing { .. })
                    ) {
                        tracing::debug!(%address, "Dial to sticky peer failed: {error}");
                    }
                }
            }

            // Failed incoming connections. `ListenError::Denied` is the
            // connection limits refusing a connection.
            SwarmEvent::IncomingConnectionError { peer_id, error, .. } => {
                match error {
                    // This is the bouncer (Connection Limits) doing its job.
                    libp2p::swarm::ListenError::Denied { cause } => {
                        tracing::debug!(
                            peer = ?peer_id.map(|p| p.to_string()).unwrap_or_else(|| "Unknown".to_string()),
                            %cause,
                            "Incoming connection bounced: Diversity or Capacity limit reached."
                        );
                    }
                    // Other errors (Transport noise, TLS fails, timeouts)
                    _ => {
                        tracing::debug!(peer = ?peer_id, "Incoming connection failed during handshake: {:?}", error);
                    }
                }
            }

            // Non-fatal error.
            SwarmEvent::ListenerError { listener_id, error } => {
                tracing::debug!(?listener_id, "Listener failed: {:?}", error);
            }

            // Graceful closure.
            SwarmEvent::ListenerClosed {
                listener_id,
                reason,
                ..
            } => {
                // Find the matching entry in the local dictionary `relays`.
                let failing_relay = self
                    .relays
                    .iter()
                    .find_map(|(peer_id, status)| match status {
                        RelayStatus::Waiting(id) | RelayStatus::Active(_, id)
                            if *id == listener_id =>
                        {
                            Some(*peer_id)
                        }
                        _ => None,
                    });

                // A match necessarily means an *accidental* closure, because
                // intentional closures come after removing the entry from the
                // map.
                if let Some(peer_id) = failing_relay {
                    match reason {
                        Ok(_) => {
                            tracing::debug!(
                                %peer_id,
                                "Relay listener closed gracefully, but a match \
                                was still found! Possible reasons: a) remote \
                                closed it; b) unexpected race condition."
                            )
                        }
                        Err(e) => {
                            // The actual error lives so deep in the nested data
                            // structure that it is impossible to pattern match
                            // for. So format and parse the string instead.
                            let is_resource_limit =
                                format!("{e:?}").contains("ResourceLimitExceeded");

                            // No cause for alarm if the remote has no relay
                            // slots left.
                            if is_resource_limit {
                                tracing::trace!("Relay reservation with {peer_id} failed due to resource limit exceeded error, specifically {e:?}.");
                            } else {
                                tracing::debug!(%peer_id, "Relay reservation failed or closed with error: {:?}", e)
                            }
                        }
                    }

                    // Remove it from our tracking map.
                    self.relays
                        .entry(peer_id)
                        .and_modify(|status| *status = RelayStatus::Closed(SystemTime::now()));

                    // Finding a replacement happens automatically in the
                    // regular maintenance task `check_relays_reservations`.
                }
            }

            SwarmEvent::IncomingConnection {
                connection_id,
                local_addr: _,
                send_back_addr,
            } => {
                if let Some(reason) = self.should_bounce(&send_back_addr) {
                    tracing::warn!(target: "net::bounce", bouncee = %send_back_addr, "Bouncing incoming connection from {send_back_addr} because {reason}.");

                    // Signal the swarm to drop this connection
                    // immediately to prevent Identify/Kademlia from
                    // ever seeing this peer.
                    self.swarm.close_connection(connection_id);
                }
            }

            // Orderly or abrupt closure.
            SwarmEvent::ConnectionClosed {
                peer_id,
                cause,
                connection_id,
                ..
            } => {
                if self.swarm.is_connected(&peer_id) {
                    tracing::debug!("Redundant connection {connection_id} to {peer_id} closed.");

                    // Remove connection
                    self.active_connections.entry(peer_id).and_modify(
                        |(_timestamp, address_map)| {
                            address_map.remove(&connection_id);
                        },
                    );
                } else if let Some((_timestamp, _)) = self.active_connections.get(&peer_id).cloned()
                {
                    // Book-keep.
                    self.active_connections.remove(&peer_id);
                    self.relay_servers.remove(&peer_id);
                    tracing::debug!("Connection to peer {peer_id} closed.",);
                } else {
                    // A bounced connection because of max number of peers being
                    // reached triggers this event. We already log the bounce
                    // events. The reason we still log something here is because
                    // we cannot rule out triggers for this event.
                    tracing::trace!(target: "net::abrupt_closure", "Connection to {peer_id} closed abruptly: {:?}", cause);
                    // Do nothing: nothing to remove.
                }
            }

            // Handle successful connections.
            SwarmEvent::ConnectionEstablished {
                peer_id,
                endpoint,
                connection_id,
                ..
            } => {
                let address = endpoint.get_remote_address().clone();
                self.observed_ips.record(peer_id, &address);

                // Duplicate connection: book-keep address only. All the other
                // actions that follow should only happen on the first
                // connection to this peer.
                if self.active_connections.contains_key(&peer_id) {
                    self.active_connections.entry(peer_id).and_modify(
                        |(_timestamp, address_map)| {
                            address_map.insert(connection_id, address);
                        },
                    );
                    tracing::debug!(
                        "Established duplicate {connection_id} to peer {peer_id}; tracking address.",
                    );
                    return;
                }

                // Make room for a user-defined peer.
                let is_wanted = self.sticky_peers.contains_key(&address)
                    || self.pending_manual_dials.remove(&address);
                if is_wanted && self.upgraded_peers.lock().unwrap().len() >= self.max_num_peers {
                    tracing::info!(%address, "At peer capacity; evicting a peer for a requested one.");
                    self.disconnect_from_longest_lived_peer();
                }

                // Check for banned IPs again. The catch above in
                // `IncomingConnection` is a good first filter but because of
                // race conditions, masked addresses, and automatic outgoing
                // dials (as happens in Kademlia), it is possible for banned
                // connections to get to this stage.
                if let Some(reason) = self.should_bounce(&address) {
                    tracing::warn!(target: "net::bounce", bouncee = %address, "Bouncing established connection to {address} because {reason}.");
                    self.swarm.close_connection(connection_id);
                    return;
                }

                // Connection was successfully established, so erase information
                // about prior failures.
                self.address_book.reset_fail_count(peer_id);
                let direction = if endpoint.is_dialer() {
                    "Outbound"
                } else {
                    "Inbound"
                };
                tracing::debug!("{direction} connection established with {peer_id} at {address}.");

                // If this address belongs to one of our sticky peers (`--peer`
                // CLI arguments) then make sure we record the `PeerId`.
                if self.sticky_peers.contains_key(&address) {
                    self.sticky_peers.entry(address.clone()).and_modify(|p| {
                        match p {
                            StickyPeer::None | StickyPeer::Dialing { .. } => {
                                tracing::debug!(%peer_id, "Found peer id of sticky peer {address}.");
                                *p = StickyPeer::Connected(peer_id);
                            },
                            StickyPeer::Connected(pid) => {
                                if *pid != peer_id {
                                    tracing::debug!(%peer_id, "Found *new* peer id of sticky peer {address}.");
                                    *pid = peer_id;
                                }
                            },
                        }
                    });
                }

                // Store the new connection.
                self.active_connections
                    .entry(peer_id)
                    .and_modify(|(_timestamp, address_map)| {
                        address_map.insert(connection_id, address.clone());
                    })
                    .or_insert((SystemTime::now(), HashMap::from([(connection_id, address)])));

                // Note: Identify and Kademlia will now automatically start
                // their handshakes over this new "open line."
            }

            _ => {}
        }
    }

    /// Check if a connection to the given address should be disallowed.
    ///
    /// Return Some(reason) with reason: BounceReason if the connection should
    /// be bounced; and None otherwise.
    fn should_bounce(&self, address: &Multiaddr) -> Option<BounceReason> {
        if let Some(ip) = ip_of(address) {
            if self.black_list.is_banned(&ip) {
                tracing::debug!("IP is banned");
                return Some(BounceReason::Banned);
            }
        } else if address
            .iter()
            .all(|proto| matches!(proto, libp2p::multiaddr::Protocol::P2p(_)))
        {
            // Accept incoming connections via single-hop circuits.
            return None;
        } else {
            tracing::debug!("No IP address and not bare p2p");
            return Some(BounceReason::UnsupportedAddressFormat);
        }

        None
    }

    /// Handles Identify protocol events to synchronize protocol versions and
    /// external address observations.
    fn handle_identify_event(&mut self, event: libp2p::identify::Event) {
        match event {
            // We received Identify info from a remote peer.
            libp2p::identify::Event::Received { peer_id, info, .. } => {
                if peer_id == *self.swarm.local_peer_id() {
                    tracing::trace!("Received Identify event from ourselves.");
                    return;
                }

                tracing::trace!(peer = %peer_id, "Received identify info");
                tracing::trace!("--- Identify Diagnostic for {} ---", peer_id);
                tracing::trace!("Protocols supported by remote: {:?}", info.protocols);
                tracing::trace!("Observed Address: {:?}", info.observed_addr);
                tracing::trace!("Agent Version: {:?}", info.agent_version);
                tracing::trace!("Addresses: [{}]", info.listen_addrs.iter().join(", "));

                // Check if the peer speaks the same Neptune version as us.
                let network = self.global_state_lock.cli().network;
                let local_protocol_version = Self::protocol_version(network);
                if info.protocol_version != local_protocol_version {
                    tracing::trace!(
                        peer = %peer_id,
                        version = %info.protocol_version,
                        "Peer is running an incompatible protocol version. Expected: {}",
                        local_protocol_version
                    );

                    // Trigger a disconnect; we want Neptune-only, on correct
                    // network.
                    self.swarm.disconnect_peer_id(peer_id).ok();
                    return;
                }

                // If the sets of supported subprotocols differ, log a debug
                // message.
                if let Some(local_protocols) = &self.active_protocols {
                    let remote_protocols: HashSet<_> = info.protocols.iter().cloned().collect();
                    let missing_in_remote: Vec<_> =
                        local_protocols.difference(&remote_protocols).collect();
                    let extra_in_remote: Vec<_> =
                        remote_protocols.difference(local_protocols).collect();

                    if !missing_in_remote.is_empty() || !extra_in_remote.is_empty() {
                        tracing::debug!(
                            "Protocol mismatch with peer {peer_id}. Missing: [{}], Extra: [{}]",
                            missing_in_remote.iter().join(", "),
                            extra_in_remote.iter().join(", "),
                        );
                    }
                }

                // The remote peer told us what our IP/port looks like from
                // their perspective. This is useful for AutoNAT and for our own
                // reachability logic.
                tracing::debug!(
                    peer = %peer_id,
                    observed_addr = %info.observed_addr,
                    "Remote peer observed us at a specific address."
                );

                if info.protocols.contains(&libp2p::relay::HOP_PROTOCOL_NAME) {
                    self.relay_servers.insert(peer_id);
                }

                // Keep a record of this peer in our address book, or update it.
                self.address_book.insert_or_update(
                    peer_id,
                    info.listen_addrs.clone(),
                    info.agent_version,
                    info.protocol_version,
                    info.protocols,
                );

                // Prune if necessary, to avoid state bloat.
                self.address_book.prune_to_length(ADDRESS_BOOK_MAX_SIZE);

                #[cfg(test)]
                if self.force_relay_reservation && self.relays.is_empty() {
                    self.request_peer_relays(1);
                }

                // Activate the Kademlia "Bridge": feed the addresses to
                // Kademlia. Filter out local addresses.
                let is_global = |multiaddr: &Multiaddr| {
                    multiaddr.iter().any(|protocol| {
                        // Disallow addresses not globally reachable
                        match protocol {
                            libp2p::multiaddr::Protocol::Ip4(ip) => {
                                !ip.is_link_local()
                                    && !ip.is_loopback()
                                    && !ip.is_private()
                                    && !ip.is_unspecified()
                            }
                            libp2p::multiaddr::Protocol::Ip6(ip) => {
                                !ip.is_loopback()
                                    && !ip.is_unspecified()
                                    && !ip.is_unicast_link_local()
                                    && !ip.is_unique_local()
                            }
                            _ => false,
                        }
                    })
                };
                for addr in info.listen_addrs {
                    if self.global_state_lock.cli().restrict_peers_to_list {
                        break;
                    }
                    if self.accepts_local_addresses || is_global(&addr) {
                        self.swarm
                            .behaviour_mut()
                            .kademlia
                            .add_address(&peer_id, addr);
                    }
                }

                // If the address that the peer sees us at is global, that might
                // be important info. So use and remember it.
                if is_global(&info.observed_addr) {
                    // Advance the reachability state machine and act
                    // accordingly.
                    self.reachability_state
                        .handle_external_address(info.observed_addr);
                    if let Some(external_address) = self.reachability_state.is_pending() {
                        // We know we are behind a NAT. Add the external address
                        // to the list of advertised addresses anyway so that
                        // the relay server knows how to find us. Other peers
                        // might not be able to reach us here but that's the
                        // cost of doing business.
                        tracing::debug!("Requesting relay reservations because reachability state is Pending with external address {external_address}.");
                        self.add_external_address(external_address);
                        self.request_peer_relays(3);
                    } else if let ReachabilityState::UnknownWithExternalAddress(external_address) =
                        &self.reachability_state
                    {
                        // If the NAT status is not yet known, add the external
                        // address to the swarm to be advertised to the rest of
                        // the world. Then AutoNAT will trial it and determine
                        // whether it is publicly reachable or not.
                        self.add_external_address(external_address.clone());
                    }
                }
            }

            // We successfully sent our Identify info to a peer in response to
            // a request.
            libp2p::identify::Event::Sent { peer_id, .. } => {
                tracing::trace!(peer = %peer_id, "Sent identify info to peer");
            }

            // We successfully sent our Identify info to a peer at our own
            // behest.
            libp2p::identify::Event::Pushed { peer_id, info, .. } => {
                tracing::trace!(peer = %peer_id, "Pushed identify info to peer");

                // Cache the list of supported protocols for later comparison.
                self.active_protocols = Some(info.protocols.into_iter().collect());
            }

            // An error occurred during the Identify exchange.
            libp2p::identify::Event::Error { peer_id, error, .. } => {
                tracing::debug!(peer = %peer_id, "Identify error: {:?}", error);
            }
        }
    }

    /// Handles events generated by the Relay Server `Behaviour`.
    ///
    /// The Relay Server acts as a "matchmaker" or "hop" node, allowing two
    /// peers to communicate when both are behind restrictive NATs. This handler
    /// primarily provides telemetry for monitoring the load and health of the
    /// relay service. In other words, its main function is logging.
    ///
    /// This relay should only be used briefly to coordinate a hole-punch.
    /// Long-lived circuits or high volumes of denied requests may indicate
    /// either a surge in private nodes or peers failing to establish direct
    /// connections.
    fn handle_relay_server_event(&mut self, event: libp2p::relay::Event) {
        match event {
            // A peer successfully reserved a sub-address.
            libp2p::relay::Event::ReservationReqAccepted { src_peer_id, .. } => {
                tracing::trace!(peer = %src_peer_id, "Accepted relay reservation.");
            }

            // A peer tried to reserve, but hit the `max_reservations` limit.
            libp2p::relay::Event::ReservationReqDenied { src_peer_id, .. } => {
                tracing::debug!(peer = %src_peer_id, "Denied relay reservation (limit reached).");
            }

            // A circuit (data pipe) was actually opened between two peers.
            libp2p::relay::Event::CircuitReqAccepted {
                src_peer_id,
                dst_peer_id,
            } => {
                tracing::debug!(
                    from = %src_peer_id,
                    to = %dst_peer_id,
                    "Relay circuit established."
                );
            }

            // The data pipe was closed.
            libp2p::relay::Event::CircuitClosed {
                src_peer_id,
                dst_peer_id,
                error,
            } => {
                if let Some(e) = error {
                    tracing::trace!(from = %src_peer_id, to = %dst_peer_id, "Relay circuit closed with error: {:?}.", e);
                } else {
                    tracing::trace!(from = %src_peer_id, to = %dst_peer_id, "Relay circuit closed gracefully.");
                }
            }

            // Denied a circuit request (e.g., too many active pipes).
            libp2p::relay::Event::CircuitReqDenied {
                src_peer_id,
                dst_peer_id,
                ..
            } => {
                tracing::trace!(from = %src_peer_id, to = %dst_peer_id, "Denied relay circuit request.");
            }

            // Other events are not important enough to log.
            _ => {}
        }
    }

    /// Handles events emitted by the Relay Client behavior.
    ///
    /// This handler tracks the status of our reservations (proxy addresses) on
    /// remote relay nodes. Successful reservations allow this node to be
    /// reachable via a `/p2p-circuit` address, which is essential for inbound
    /// connectivity when behind a NAT.
    ///
    /// Note: Failures to initiate or maintain a reservation are often reported
    /// as `SwarmEvent::ListenerClosed` or `SwarmEvent::ListenerError` rather
    /// than through this behavior-specific handler, as relay reservations are
    /// managed as swarm listeners.
    fn handle_relay_client_event(&mut self, event: libp2p::relay::client::Event) {
        match event {
            libp2p::relay::client::Event::ReservationReqAccepted { relay_peer_id, .. } => {
                self.relays.entry(relay_peer_id).and_modify(|status| {
                    status.activate();
                });

                tracing::trace!(peer = %relay_peer_id, "Relay reservation accepted.");
            }
            libp2p::relay::client::Event::OutboundCircuitEstablished { relay_peer_id, .. } => {
                tracing::trace!(relay = %relay_peer_id, "Outbound relayed connection established.");
            }
            libp2p::relay::client::Event::InboundCircuitEstablished { src_peer_id, .. } => {
                tracing::trace!(relay = %src_peer_id, "Inbound relayed connection established.");
            }
        }
    }

    /// Handles events from the DCUtR (Direct Connection Upgrade through Relay)
    /// behavior.
    ///
    /// DCUtR coordinates with remote peers to "upgrade" an existing relayed
    /// connection into a direct one. It works by using the relay connection as
    /// a signaling channel to synchronize a simultaneous outbound dial (TCP
    /// hole punch) from both ends.
    ///
    /// When the result is [Ok], a new direct connection has been established.
    /// The swarm automatically prioritizes this direct connection for future
    /// traffic, though the relayed connection may remain open as a fallback.
    fn handle_dcutr_event(&mut self, event: libp2p::dcutr::Event) {
        let libp2p::dcutr::Event {
            remote_peer_id,
            result,
        } = event;

        match result {
            Ok(_connection_id) => {
                tracing::info!(
                    peer_id = %remote_peer_id,
                    "Hole punch succeeded \\o/ - Connection is now direct."
                );
            }
            Err(e) => {
                // Hole punching is expected to fail in many environments,
                // e.g. behind symmetric NATs. The relayed connection carries
                // no peer loop, so without the upgrade it only holds a slot.
                tracing::debug!(
                    peer_id = %remote_peer_id,
                    "Hole punch failed: {e}. Closing relayed connection."
                );
                let relayed_only = self
                    .active_connections
                    .get(&remote_peer_id)
                    .is_some_and(|(_, addresses)| addresses.values().all(Self::is_relayed));
                if relayed_only {
                    self.swarm.disconnect_peer_id(remote_peer_id).ok();
                }
            }
        }
    }

    /// Handles events from the Kademlia Distributed Hash Table (DHT).
    ///
    /// Kademlia is the "proactive" discovery engine that allows the network to
    /// scale. It operates on a "one-hop-removed" logic: instead of knowing
    /// every peer, our node knows a few neighbors who act as leads to find
    /// others.
    ///
    /// ## Mechanics
    ///
    /// ### 1. The Pulse (Network Visibility)
    ///
    /// Instead of looking for a specific node, we monitor these events to
    /// ensure we are successfully "plugged in" to the global network map.
    ///
    /// * **The Pulse**: Every `RoutingUpdated` event is a sign that our node is
    ///   becoming a "well-connected hub." The more peers we have in our
    ///   k-buckets, the better we can help *other* nodes find what they are
    ///   looking for.
    ///
    /// ### 2. The Bridge (Contributing to Health)
    ///
    /// We contribute to network health by sharing what we know.
    ///
    /// By adding peers from `Identify` into `Kademlia`, we aren't just helping
    /// ourselves; we are making those peers discoverable to the rest of the
    /// Neptune Cash network through our own routing table.
    ///
    /// ### 3. The One-Hop Crawl (Proactive Discovery)
    ///
    /// Since we aren't looking for a specific node, the "Bootstrap" query acts
    /// as a **Network Crawl**.
    ///
    /// As the crawl progresses, our node "bubbles up" in the routing tables of
    /// others, increasing our own connectivity.
    fn handle_kademlia_event(&mut self, event: libp2p::kad::Event) {
        match event {
            // The pulse: routing table grows.
            libp2p::kad::Event::RoutingUpdated {
                peer, is_new_peer, ..
            } => {
                if is_new_peer {
                    tracing::debug!(peer_id = %peer, "DHT: New peer discovered and added to buckets. Running Kademlia bootstrap.");
                    // We perform the debug crawl in a separate block
                    {
                        let kad = &mut self.swarm.behaviour_mut().kademlia;
                        let mut peer_count = 0;
                        for bucket in kad.kbuckets() {
                            for _entry in bucket.iter() {
                                peer_count += 1;
                            }
                        }
                        tracing::trace!("Kademlia Routing Table size: {}", peer_count);
                    }
                    let random_peer = PeerId::random();
                    self.swarm
                        .behaviour_mut()
                        .kademlia
                        .get_closest_peers(random_peer);
                } else {
                    tracing::debug!(peer_id = %peer, "DHT: new addresses found for existing peer.");
                }
            }

            // The crawl: this event fires as the "one-hop" recursive search
            // progresses. Each triggered event corresponds to one hop.
            libp2p::kad::Event::OutboundQueryProgressed {
                result: libp2p::kad::QueryResult::Bootstrap(Ok(status)),
                ..
            } => {
                tracing::debug!(
                    remaining = status.num_remaining,
                    "Hop! DHT bootstrap in progress..."
                );
            }
            libp2p::kad::Event::OutboundQueryProgressed {
                result: libp2p::kad::QueryResult::Bootstrap(Err(e)),
                ..
            } => {
                tracing::warn!("Boink! DHT bootstrap ran into error: {e}.");
            }
            _ => {}
        }
    }

    /// Process events from the `StreamGateway` subprotocol to transform a raw
    /// libp2p stream into bidirectional stream compatible with the Neptune
    /// peer-loop architecture.
    ///
    /// This function acts as the bridge between the asynchronous `libp2p` swarm
    /// and the dedicated actor loops managed by the `NetworkActor`. When a new
    /// stream is successfully "hijacked" and the initial handshake is
    /// negotiated:
    ///
    ///  1. **Context Recovery**: It retrieves the peer's network address from
    ///     the internal `address_map` to maintain consistency with legacy
    ///     expectations.
    ///  2. **Loop Spawning**: It initializes a new peer-specific message
    ///     handler (the legacy event loop) by providing it with the hijacked
    ///     stream and a subscription to the global main-to-peer broadcast
    ///     channel.
    ///  3. **Application Notification**: It signals to the main loop that a
    ///     new, authenticated peer is fully operational and ready for
    ///     synchronization.
    ///
    /// If no peer loop is spawned, the connection is closed, except when
    /// refused for lack of room which keeps the connection for Identify and
    /// Kademlia, required for communicating potential peers to the other node.
    fn handle_stream_gateway_event(&mut self, event: GatewayEvent) {
        let (peer_id, connection_id, remote_handshake, encoding, stream, inbound) = match event {
            GatewayEvent::HandshakeReceived {
                peer_id,
                connection_id,
                remote_handshake,
                encoding,
                stream,
                inbound,
            } => (
                peer_id,
                connection_id,
                remote_handshake,
                encoding,
                stream,
                inbound,
            ),
            GatewayEvent::HandshakeFailed {
                peer_id,
                connection_id,
            } => {
                tracing::debug!(peer = %peer_id, "Closing connection without a completed handshake.");
                self.swarm.close_connection(connection_id);
                return;
            }
        };

        tracing::trace!(peer = %peer_id, "New peer stream hijacked via StreamGateway");

        // Generate a new the receiver channel for this specific peer.
        let from_main_rx = self.main_to_peer_broadcast.subscribe();

        // Fetch address from carefully maintained address map.
        let Some((_timestamp, address)) = self.active_connections.get(&peer_id).cloned() else {
            tracing::warn!(
                peer = %peer_id,
                "Closing connection: no address is tracked for this peer."
            );
            self.swarm.close_connection(connection_id);
            return;
        };

        // Refuse connections to peers we are already connected to.
        if let Some(reason) =
            Self::already_connected_reason(&self.global_state_lock, peer_id, &remote_handshake)
        {
            tracing::debug!(peer = %peer_id, "Closing connection: {reason}.");
            self.swarm.close_connection(connection_id);
            return;
        }

        // Non-sticky connections may be refused by configuration
        let is_sticky = address.values().any(|a| self.sticky_peers.contains_key(a));
        let cli = self.global_state_lock.cli();
        if !is_sticky && (cli.restrict_peers_to_list || inbound && cli.refuses_incoming()) {
            tracing::debug!(peer = %peer_id, "Closing connection: peer loops with this peer are refused by configuration.");
            self.swarm.close_connection(connection_id);
            return;
        }

        // Refuse a peer loop beyond the limit, but keep the connection: it
        // serves Identify and Kademlia until it idles out.
        if !is_sticky && self.upgraded_peers.lock().unwrap().len() >= self.max_num_peers {
            tracing::debug!(peer = %peer_id, "Refusing peer loop: maximum number of peers reached.");
            let mut peer_stream = bridge_libp2p_stream(stream, encoding);
            let patience =
                Duration::from_secs(self.global_state_lock.cli().handshake_timeout.into());
            tokio::spawn(async move {
                let status = TransferConnectionStatus::Refused(
                    ConnectionRefusedReason::MaxPeerNumberExceeded,
                );
                let _ = peer_stream
                    .send(PeerMessage::ConnectionStatus(status))
                    .await;

                // Hold the stream until the peer has read the refusal and
                // closed its end. Dropping it now would reset the stream and
                // fail any write the peer has in flight before it reads.
                let drain = async { while let Ok(Some(_)) = peer_stream.try_next().await {} };
                let _ = tokio::time::timeout(patience, drain).await;
            });
            return;
        }

        // Spawn the blockchain peer loop with the hijacked stream.
        // Prefer a direct address: a relayed one names the relay.
        let peer_address = address
            .values()
            .find(|address| Self::is_direct(address))
            .or_else(|| address.values().next())
            .cloned()
            .unwrap_or_else(|| Multiaddr::from(Ipv4Addr::new(127, 0, 0, 1)));
        if let Some(loop_handle) = self.spawn_peer_loop(
            peer_id,
            connection_id,
            peer_address,
            *remote_handshake,
            encoding,
            stream,
            inbound,
            from_main_rx,
        ) {
            // Notify the rest of the application that a peer is ready.
            let _ = self
                .event_tx
                .send(NetworkEvent::NewPeerLoop { loop_handle });
        } else {
            self.swarm.close_connection(connection_id);
        }
    }

    /// Returns why a freshly handshaked peer must be refused because it is
    /// already connected, or `None` if it is not.
    fn already_connected_reason(
        global_state_lock: &GlobalStateLock,
        peer_id: PeerId,
        remote_handshake: &HandshakeData,
    ) -> Option<&'static str> {
        global_state_lock.peers().with_connected(|connected| {
            if connected
                .values()
                .any(|pi| pi.instance_id() == remote_handshake.instance_id)
            {
                Some("already connected to peer with this instance ID")
            } else if connected.contains_key(&peer_id) {
                Some("already connected to peer with this peer ID")
            } else {
                None
            }
        })
    }

    /// Handles events emitted by the AutoNAT behavior to determine the node's
    /// network reachability.
    ///
    /// AutoNAT works by asking remote peers to attempt a "dial back" to our
    /// observed addresses. This function processes the results of those probes:
    ///
    /// * **Inbound/Outbound Probes**: Logged at the debug level. These
    ///   represent the active probing mechanism where we either assist others
    ///   or request assistance to determine our own reachability. No manual
    ///   intervention is required as the behavior handles the underlying
    ///   protocol exchange.
    ///
    /// * **Status Changes**: Logged at the info level. This is the critical
    ///   output of the behavior.
    ///   - `Public`: Confirms the node is directly accessible from the
    ///     internet.
    ///   - `Private`: Indicates the node is behind a NAT or firewall and
    ///     requires **Relay** and **DCUtR** to be reachable by others.
    ///   - `Unknown`: The initial state before enough probes have been
    ///     completed to form a consensus on reachability.
    fn handle_autonat_event(&mut self, event: libp2p::autonat::Event) {
        match event {
            // Someone asked us "can you see me?" and we respond(ed).
            libp2p::autonat::Event::InboundProbe(_inbound_probe_event) => {
                tracing::debug!("Peer query for NAT reachability; delegating event for automatic handling by libp2p::auto_nat.");
            }

            // We asked someone "can you see me?" and they respond(ed).
            libp2p::autonat::Event::OutboundProbe(_outbound_probe_event) => {
                tracing::debug!("Queried peer for NAT reachability; delegating event for automatic handling by libp2p::auto_nat.");
            }

            // New NAT status
            libp2p::autonat::Event::StatusChanged { old: _, new } => {
                let status = match new.clone() {
                    libp2p::autonat::NatStatus::Public(multiaddr) => {
                        format!("Public({})", multiaddr)
                    }
                    libp2p::autonat::NatStatus::Private => "Private".to_string(),
                    libp2p::autonat::NatStatus::Unknown => "Unknown".to_string(),
                };
                tracing::info!("New NAT status: {status}");

                // Do something (besides logging messages).
                // (And no we cannot integrate this match statement into the
                // match statement above because then the order of the log
                // messages will make no sense.)
                match new.clone() {
                    libp2p::autonat::NatStatus::Public(multiaddr) => {
                        // Tell the Swarm to announce this address in future
                        // Identify handshakes.
                        self.add_external_address(multiaddr.clone());

                        // If we were using proxy addresses, clean them up.
                        self.cleanup_relays();

                        // Set Kademlia mode to server.
                        self.swarm
                            .behaviour_mut()
                            .kademlia
                            .set_mode(Some(libp2p::kad::Mode::Server));
                    }
                    libp2p::autonat::NatStatus::Private => {
                        // Set Kademlia mode to client. It is not reachable
                        // until we have relays.
                        self.swarm
                            .behaviour_mut()
                            .kademlia
                            .set_mode(Some(libp2p::kad::Mode::Client));
                    }
                    libp2p::autonat::NatStatus::Unknown => {}
                }

                // Advance the reachability state machine with this new info and
                // act accordingly.
                self.reachability_state.handle_new_nat_status(new);
                if let Some(external_address) = self.reachability_state.is_pending() {
                    tracing::debug!(
                        "Requesting relay reservations because reachability state is Pending with \
                        external address {external_address}."
                    );
                    self.request_peer_relays(3);
                } else if self.reachability_state.is_private_and_waiting() {
                    tracing::debug!(
                        "Advanced reachability state with new NAT status (private) and now waiting \
                        for external address."
                    );
                }
            }
        }
    }

    /// Handle events from the UPnP (Universal Plug and Play) behavior.
    ///
    /// UPnP proactively attempts to map local ports to external ones on the
    /// gateway (router). This is a "best-effort" protocol; success allows the
    /// node to become publicly reachable, while failure simply leaves the node
    /// in the `NatStatus::Private` state. From here, the
    /// [`RelayStrategy`](super::reachability::RelayStrategy) of
    /// [`ReachabilityState::Private`] is activated, which ultimately culminates
    /// in DCUtR (Hole Punching).
    ///
    /// # Protocol Interactions
    ///
    /// - **Identify**: New external addresses are added to the Swarm's address
    ///   list so they can be shared with peers via Identify.
    /// - **AutoNAT**: Will eventually dial these external addresses to verify
    ///   that the mapping actually allows inbound traffic (to account for lying
    ///   NATs or routers).
    fn handle_upnp_event(&mut self, event: libp2p::upnp::Event) {
        match event {
            libp2p::upnp::Event::NewExternalAddr {
                external_addr: addr,
                ..
            } => {
                tracing::info!("UPnP: NAT successfully mapped a new external address: {addr}");
                self.add_external_address(addr.clone());
                self.reachability_state.handle_upnp_success(addr);
                self.cleanup_relays();
            }

            libp2p::upnp::Event::ExpiredExternalAddr {
                external_addr: addr,
                ..
            } => {
                tracing::debug!("UPnP: External mapping for {addr} has expired or was removed.");
                self.reachability_state.reset();
                self.swarm.behaviour_mut().autonat.probe_address(addr);
            }

            libp2p::upnp::Event::GatewayNotFound => {
                tracing::debug!("UPnP: No UPnP-enabled gateway found on the local network.");
            }

            libp2p::upnp::Event::NonRoutableGateway => {
                tracing::warn!("UPnP: The gateway is not exposed to the public network.");
            }
        }
    }

    /// Handle events from the Ping behavior.
    ///
    /// Log round-trip time at debug level and failures at warn level.
    fn handle_ping_event(&mut self, event: libp2p::ping::Event) {
        match event.result {
            Ok(duration) => {
                tracing::trace!("Ping: RTT to {} is {:?}", event.peer, duration);
            }
            Err(e) => {
                tracing::warn!("Ping: Failure with peer {}: {:?}", event.peer, e);
                // libp2p-ping automatically handles connection closure if
                // 'max_failures' is reached.
            }
        }
    }

    /// Handle messages (commands) from the Main Loop.
    ///
    /// # Return Value
    ///
    ///  - `Err(_)`` if something went wrong badly enough to warrant the
    ///    application (or at least the libp2p NetworkActor) to shut down
    ///    immediately.
    ///  - `Ok(Self::KEEP_ALIVE)` to keep the event loop running.
    ///  - `Ok(!Self::KEEP_ALIVE)` to gracefully shut down the event loop.
    #[allow(
        clippy::unnecessary_wraps,
        reason = "function signature anticipates more complex, fallible commands"
    )]
    async fn handle_command(&mut self, command: NetworkActorCommand) -> Result<bool, ActorError> {
        match command {
            NetworkActorCommand::Dial(addr) => {
                tracing::debug!("Manual dial requested for address: {}", addr);

                // If the peer was banned as a result of poor standing, then the
                // Dial overturns that ban. If the peer is banned as a result of
                // a `--ban <IP>` CLI argument, that ban stands.
                if let Some(ip_addr) = addr.iter().find_map(|protocol| match protocol {
                    libp2p::multiaddr::Protocol::Ip4(ipv4_addr) => Some(IpAddr::V4(ipv4_addr)),
                    libp2p::multiaddr::Protocol::Ip6(ipv6_addr) => Some(IpAddr::V6(ipv6_addr)),
                    _ => None,
                }) {
                    if let Some(timestamp) = self.black_list.list.remove(&ip_addr) {
                        tracing::info!(%ip_addr, "Dialed peer was banned until {:?}; now unbanned.", timestamp);

                        // The main loop must not forget to boost the peer's
                        // standing, or they will not be able to set up a
                        // Gateway / peer loop connection. However, this boost
                        // is the main loop's responsibility and should be done
                        // in conjunction with issuing the `Dial` command.
                    }
                }

                // A full node makes room for this peer once the dial
                // succeeds; see `ConnectionEstablished`.
                self.pending_manual_dials.insert(addr.clone());

                // We use the swarm's dial method. libp2p handles the underlying
                // TCP/transport logic.
                if let Err(e) = self.dial(addr.clone()) {
                    tracing::warn!("Failed to dial {addr}: {e}");
                }
            }

            NetworkActorCommand::Listen(addr) => {
                tracing::debug!(%addr, "Received command to listen");
                if let Err(e) = self.listen(addr.clone()) {
                    tracing::error!(%addr, error = %e, "Failed to start listening");
                    // Optional: notify main loop of failure via event_tx
                } else {
                    tracing::debug!(%addr, "Successfully bound to address");
                }
            }

            NetworkActorCommand::CloseConnection(connection_id) => {
                self.swarm.close_connection(connection_id);
            }

            NetworkActorCommand::Ban(malicious_peer) => {
                let mut bannable_ips = HashSet::new();

                match malicious_peer {
                    itertools::Either::Left(malicious_peer_id) => {
                        // Only ban peers based on observed IPs, not self-
                        // reported IPs as these can be lied about.
                        let active_connection_addresses = self
                            .active_connections
                            .get(&malicious_peer_id)
                            .cloned()
                            .into_iter()
                            .flat_map(|(_ts, adm)| adm.values().cloned().collect_vec());
                        for address in active_connection_addresses {
                            // Ignore relay addresses: avoid banning relay
                            // servers.
                            if address.iter().any(|proto| {
                                matches!(proto, libp2p::multiaddr::Protocol::P2pCircuit)
                            }) {
                                continue;
                            }

                            if let Some(ip) = ip_of(&address) {
                                bannable_ips.insert(ip);
                            }
                        }

                        // The peer may already be gone by the time the ban is
                        // handled, so fall back on where it was seen earlier.
                        bannable_ips.extend(self.observed_ips.get(&malicious_peer_id));

                        // Disconnect
                        let _ = self.swarm.disconnect_peer_id(malicious_peer_id);
                    }
                    itertools::Either::Right(ip_addr) => {
                        bannable_ips.insert(ip_addr);
                    }
                }

                // Hammer
                if bannable_ips.is_empty() {
                    tracing::warn!("Could not ban peer because no IP addresses for it are known.");
                } else {
                    tracing::info!("Banning IP addresses [{}].", bannable_ips.iter().join(", "));
                    for ip in bannable_ips {
                        self.black_list.ban(ip);
                    }
                }
            }

            NetworkActorCommand::Unban(ip_addr) => {
                if !self.black_list.unban(&ip_addr) {
                    tracing::warn!("Unbanned IP address {ip_addr} was not in black list.");
                }
            }

            NetworkActorCommand::UnbanAll => {
                let keys = self.black_list.list.keys().copied().collect_vec();
                for entry in keys {
                    self.black_list.unban(&entry);
                }
            }

            NetworkActorCommand::Shutdown => {
                tracing::debug!("Network Actor shutting down Swarm...");

                // Trigger UPnP DeletePortMapping
                // By explicitly removing these listeners, we trigger the UPnP
                // behavior to send 'DeletePortMapping' requests to
                // gateways/routers, ensuring ports don't remain "ghosted" after
                // exit.
                for id in &self.active_listeners {
                    let _ = self.swarm.remove_listener(*id);
                }

                // Give the UPnP behavior one 'tick' to process the removal
                // and send the network packets.
                tokio::task::yield_now().await;

                // Disable peer discovery: put Kademlia into client mode.
                self.swarm
                    .behaviour_mut()
                    .kademlia
                    .set_mode(Some(libp2p::kad::Mode::Client));

                // Set max num peers to zero. Any incoming connection attempts
                // will now be 'Denied'.
                self.max_num_peers = 0;

                // Save the address book.
                if let Err(e) = self.address_book.save_to_disk() {
                    tracing::warn!("Failed to persist address book: {e}.");
                }

                // Save the black list.
                if let Err(e) = self.black_list.save_to_disk() {
                    tracing::warn!("Failed to persist black list: {e}.")
                }

                // Break connections.
                let peers = self.swarm.connected_peers().copied().collect_vec();
                for peer_id in peers {
                    // Send 'FIN' or 'CLOSE_FRAME': "I'm leaving, don't try to
                    // dial me back."
                    let _ = self.swarm.disconnect_peer_id(peer_id);
                }

                // Wait 2 seconds to flush frames, clear buffers, update
                // counters, etc.
                tokio::time::sleep(tokio::time::Duration::from_secs(2)).await;

                // Do not touch the peer loops here, just stop the Actor's own
                // loop.
                return Ok(!Self::KEEP_ALIVE);
            }
            NetworkActorCommand::ProbeNat => {
                tracing::debug!("Triggering NAT probe...");
                // Call `autonat.probe_address` with a good guess at our own
                // public address. Where to get that good guess from?
                //  1. external addresses confirmed by the swarm;
                //  2. listen addresses,
                //  3. localhost. (This last one is obviously not publicly
                //     reachable but the point is to trigger the `prove_address`
                //     logic.)
                let mut addresses: Vec<Multiaddr> =
                    self.swarm.external_addresses().cloned().collect();
                if addresses.is_empty() {
                    addresses = self.swarm.listeners().cloned().collect();
                }
                if addresses.is_empty() {
                    tracing::warn!(
                        "No listeners or external addresses found. Using fallback loopback."
                    );
                    if let Ok(fallback) = "/ip4/127.0.0.1/tcp/0".parse::<Multiaddr>() {
                        addresses.push(fallback);
                    }
                }

                // If we do have more than one good guess at our own public
                // address, then probe all of them.
                for addr in addresses {
                    // This tells AutoNAT: "I think these are my public
                    // addresses. Please ask a random server to try and dial me
                    // here."
                    self.swarm.behaviour_mut().autonat.probe_address(addr);
                }
            }
            NetworkActorCommand::ResetRelayReservations => {
                tracing::debug!("Resetting relay reservations ...");

                for (peer_id, status) in self.relays.drain() {
                    tracing::debug!(%peer_id, "Evicting relay to force re-reservation.");
                    if let Some(listener_id) = status.listener_id() {
                        self.swarm.remove_listener(listener_id);
                    }
                    let _ = self.swarm.disconnect_peer_id(peer_id);
                    self.active_connections.remove(&peer_id);
                }
            }
            NetworkActorCommand::GetNetworkOverview(channel) => {
                log_slow_scope!(fn_name!() + "::NetworkActorCommand::GetNetworkOverview");

                tracing::trace!("Assembling network overview ...");
                let overview = self.assemble_overview();
                if channel.send(overview).is_err() {
                    tracing::error!("Cannot send NetworkOverview from NetworkActor over one-shot.");
                }
            }
        }

        Ok(Self::KEEP_ALIVE)
    }

    /// Closes all active relay listeners and clears the relay tracking state.
    ///
    /// This should be called when the node's NAT status transitions to
    /// `Public`, as maintaining relay reservations is unnecessary and consumes
    /// resources on both this node and the remote relay servers.
    fn cleanup_relays(&mut self) {
        tracing::debug!("Cleaning up relay reservations.");

        for (_peer_id, status) in self.relays.drain() {
            if let Some(listener_id) = status.listener_id() {
                if self.swarm.remove_listener(listener_id) {
                    tracing::debug!(?listener_id, "Closed relay listener.");
                }
            }
        }
    }

    /// Monitors active relay reservations.
    ///
    /// Re-launches relays to replace those that were closed abruptly, once
    /// their cool-down period has passed. Renewal of live reservations is the
    /// relay client's own job.
    fn check_relays_reservations(&mut self) {
        if self.relays.is_empty() {
            return;
        }

        // Collect and remove (abruptly) closed relays.
        let now = SystemTime::now();
        let closed_relays = self
            .relays
            .iter()
            .filter_map(|(peer_id, status)| match status {
                RelayStatus::Closed(timestamp) => {
                    let cooldown_end = *timestamp + Self::RELAY_COOLDOWN_PERIOD;
                    if now.duration_since(cooldown_end).is_ok() {
                        Some(*peer_id)
                    } else {
                        None
                    }
                }
                _ => None,
            })
            .collect_vec();
        let num_closed_relays = closed_relays.len();
        for closure in closed_relays {
            self.relays.remove(&closure);
        }

        // Request new relays to replace closed relays.
        tracing::debug!(
            "Requesting {num_closed_relays} relays to replace abruptly closed \
            ones, out of {} total relays.",
            self.relays.len()
        );
        self.request_peer_relays(num_closed_relays);
    }

    /// Make a random selection of k peers from the set of active connections
    /// that are not already serving as relays, and ask them to relay for us.
    ///
    /// This function may ask fewer peers than the supplied argument, for
    /// instance if there are not enough active connections without on-going
    /// relay commitments.
    fn request_peer_relays(&mut self, num_relays: usize) {
        if self.global_state_lock.cli().refuses_incoming() {
            return;
        }

        let num_relays = num_relays.min(Self::MAX_RELAYS.saturating_sub(self.relays.len()));
        if num_relays == 0 {
            return;
        }

        let current_relays = self.relays.keys().collect::<HashSet<_>>();
        let mut available_peers = self
            .active_connections
            .keys()
            .filter(|p| !current_relays.contains(p))
            .filter(|p| self.relay_servers.contains(p))
            .collect_vec();
        let mut rng = rand::rng().clone();
        available_peers.shuffle(&mut rng);

        tracing::trace!(
            "Requesting {num_relays} relays out of {} peers. Number of current \
            relays: {} / number of available peers: {}",
            self.active_connections.len(),
            self.relays.len(),
            available_peers.len()
        );

        let mut counter = 0;
        // Problem: this skip ends up skipping over active peers that happen
        // to have announced a circuit address later than a non-circuit
        // address.
        for &peer_id in available_peers {
            let Some((_timestamp, addresses)) = self.active_connections.get(&peer_id).cloned()
            else {
                continue;
            };

            // Address must have physical transport path (socket address). Just
            // a PeerId is not enough. Will error `MissingRelayAddr` otherwise.
            let has_physical_transport_path = |address: &Multiaddr| {
                address.iter().any(|proto| {
                    matches!(
                        proto,
                        libp2p::multiaddr::Protocol::Ip4(_) | libp2p::multiaddr::Protocol::Ip6(_)
                    )
                })
            };

            // Disallow multi-hops. So filter out addresses that already contain
            // a p2p-circuit.
            let is_already_circuit = |address: &Multiaddr| {
                address
                    .iter()
                    .any(|p| matches!(p, libp2p::multiaddr::Protocol::P2pCircuit))
            };

            // Apply filters.
            let suitable_addresses = addresses
                .values()
                .filter(|multiaddr| has_physical_transport_path(multiaddr))
                .filter(|multiaddr| !is_already_circuit(multiaddr))
                .collect_vec();

            // Select random.
            let num_suitable_addresses = suitable_addresses.len();
            if num_suitable_addresses == 0 {
                continue;
            }
            let index = rand::rng().random_range(0..num_suitable_addresses);
            let address = suitable_addresses[index].clone();

            // Construct the circuit address.
            // Format: /ip4/RELAY_IP/tcp/PORT/p2p/RELAY_ID/p2p-circuit
            let circuit_addr = address
                .clone()
                .with_p2p(peer_id)
                .unwrap_or_else(|already_qualified_addr| already_qualified_addr)
                .with(libp2p::multiaddr::Protocol::P2pCircuit);

            tracing::debug!(%peer_id, "Attempting relay reservation by listening on {}.", circuit_addr);

            // Listen on the circuit address. This activity triggers the
            // reservation, so catch and record the listener id. We will catch
            // the matching success event (`ReservationReqAccepted`) to activate
            // the relay with an accurate timestamp at that time.
            match self.swarm.listen_on(circuit_addr.clone()) {
                Ok(listener_id) => {
                    self.relays
                        .insert(peer_id, RelayStatus::Waiting(listener_id));

                    counter += 1;
                    if counter >= num_relays {
                        break;
                    }
                }
                Err(e) => {
                    tracing::error!(%circuit_addr, "Failed to initiate relay reservation: {:?}", e);
                }
            };
        }
    }

    /// Spawns a long-lived Tokio task to manage the lifecycle of a single peer
    /// connection.
    ///
    /// This function acts as the bridge between the libp2p transport and the
    /// protocol logic. It performs the following steps:
    /// 1. Derives a deterministic `SocketAddr` from the `PeerId` to maintain
    ///    compatibility with legacy state tracking (the "Pseudo-IP").
    /// 2. Subscribes to the global `MainToPeerTask` broadcast channel.
    /// 3. Upgrades the raw [`libp2p::Stream`] into a
    ///    `tokio_util::codec::framed::Framed`
    ///    [`PeerMessage`] stream using the same codec bridge already in use for
    ///    the legacy TCP stack.
    /// 4. Calls the legacy [`PeerLoopHandler::run_wrapper`] method, handing
    ///    over control of the connection to the established protocol logic.
    ///
    /// The task terminates automatically if the stream is closed or a shutdown
    /// signal is received from the main loop.
    #[expect(clippy::too_many_arguments)]
    fn spawn_peer_loop(
        &mut self,
        peer_id: PeerId,
        connection_id: libp2p::swarm::ConnectionId,
        peer_address: Multiaddr,
        remote_handshake: HandshakeData,
        encoding: WireEncoding,
        raw_stream: libp2p::Stream,
        inbound: bool,
        from_main_rx: tokio::sync::broadcast::Receiver<MainToPeerTask>,
    ) -> Option<JoinHandle<()>> {
        // Keep track of which peers get upgraded connections. Prevent same
        // peer from getting upgraded multiple times.
        let num_upgraded_peers = {
            let mut upgraded_peers = self.upgraded_peers.lock().unwrap();
            if upgraded_peers.contains(&peer_id) {
                tracing::debug!(
                    "Aborting connection upgrade because this peer was already upgraded."
                );
                return None;
            }
            upgraded_peers.insert(peer_id);
            upgraded_peers.len()
        };

        // On the 1st connection, bootstrap kademlia in order to find new peers.
        if num_upgraded_peers == 1 && !self.global_state_lock.cli().restrict_peers_to_list {
            tracing::debug!("First peer connected. Triggering initial DHT bootstrap.");
            self.swarm.behaviour_mut().kademlia.bootstrap().ok();
        }

        tracing::info!(peer = %peer_id, ?encoding, "Spawning peer loop from libp2p network actor");

        // Create immutable (across the lifetime of the connection) peer state.
        // This variable needs to be mutable because of efficient pointer reuse
        // in the course of punishments. We probably want to change that.
        let mut peer_loop_handler = PeerLoopHandler::new(
            self.peer_to_main_loop_tx.clone(),
            self.global_state_lock.clone(),
            peer_id,
            peer_address,
            remote_handshake,
            inbound,
        );

        let peer_stream = bridge_libp2p_stream(raw_stream, encoding);

        let upgraded = self.upgraded_peers.clone();
        let command_tx = self.command_tx.clone();
        Some(tokio::spawn(async move {
            // Because 'peer_stream' implements Sink + Stream + Unpin,
            // and we have the broadcast receiver, this just works.
            let refused = match peer_loop_handler
                .run_wrapper(peer_stream, from_main_rx)
                .await
            {
                Ok(()) => false,
                Err(error) if error.is::<PeerRefused>() => true,
                Err(error) => {
                    tracing::warn!(peer = %peer_id, "Peer loop exited with error: {error}");
                    false
                }
            };

            // Remove the PeerId from the set of upgraded peers, unless an
            // eviction already did.
            upgraded
                .lock()
                .expect("We do not hold the lock ever over something that can panic.")
                .remove(&peer_id);

            // The connection cannot carry another peer loop; free its slot.
            // Unless the peer refused us: then it keeps the connection for
            // Identify and Kademlia, and so do we.
            if !refused {
                let _ = command_tx
                    .send(NetworkActorCommand::CloseConnection(connection_id))
                    .await;
            }
        }))
    }

    /// Determines if a connection is direct or proxied via a relay.
    ///
    /// Neptune Cash disallows application-level protocol negotiation (the
    /// `StreamGateway`) over relayed connections for three reasons:
    ///  1. to prevent resource exhaustion on relay nodes;
    ///  2. to ensure optimal synchronization latency;
    ///  3. to ban malicious peers directly rather than banning their proxies.
    ///
    /// # Arguments
    ///
    ///  * `address` - The [`Multiaddr`](libp2p::swarm) of the peer.
    ///
    /// # Return Value
    ///
    ///  * `true` if the connection is direct (e.g., `/ip4/.../tcp/...` or `/udp/.../quic-v1`).
    ///  * `false` if the connection is relayed (contains `/p2p-circuit`).
    ///
    /// ### Why this is used instead of raw `!is_relayed()`:
    ///
    /// Neptune-Cash has a strict policy of disallowing application-level protocol
    /// negotiation (the `StreamGateway`) over relayed connections. This prevents
    /// high-bandwidth consensus and synchronization traffic from burdening public
    /// relay nodes and ensures optimal peer latency.
    ///
    /// By using this named helper, we make the intent of the "Direct-Only"
    /// policy explicit in the call site logic.
    pub(crate) fn is_direct(address: &libp2p::Multiaddr) -> bool {
        // A connection is relayed if any part of its address path
        // includes the 'p2p-circuit' protocol.
        !address
            .iter()
            .any(|p| matches!(p, libp2p::multiaddr::Protocol::P2pCircuit))
    }

    /// Whether a remote address, as tracked in `active_connections`, belongs
    /// to a relayed connection. An outbound circuit is tracked by its circuit
    /// address; an inbound one is reported by the source peer id alone, with
    /// the circuit marker on the local address.
    fn is_relayed(address: &Multiaddr) -> bool {
        !Self::is_direct(address)
            || address
                .iter()
                .all(|p| matches!(p, libp2p::multiaddr::Protocol::P2p(_)))
    }

    /// Disconnect from the longest-lived peer that has a peer loop, to make
    /// room for another peer loop.
    ///
    /// # Behavior
    ///
    /// - If multiple peers have the exact same connection time, one is chosen
    ///   arbitrarily.
    /// - If no such peer is connected, this method does nothing.
    /// - The peer is forgotten even if the [Swarm](libp2p::Swarm) fails to
    ///   perform the physical disconnect (e.g., if the peer just
    ///   disconnected).
    fn disconnect_from_longest_lived_peer(&mut self) {
        let oldest_peer = {
            let upgraded_peers = self.upgraded_peers.lock().unwrap();
            self.active_connections
                .iter()
                .filter(|(peer_id, _)| upgraded_peers.contains(peer_id))
                .min_by_key(|(_peer_id, (connected_at, _addr))| *connected_at)
                .map(|(peer_id, _)| *peer_id)
        };

        if let Some(peer_id) = oldest_peer {
            tracing::debug!(%peer_id, "Disconnecting from longest-lived peer.");

            // Tell its peer loop, which does not wake up when the connection
            // closes under it.
            let _ = self
                .main_to_peer_broadcast
                .send(MainToPeerTask::Disconnect(peer_id));

            // Signal the swarm to drop the connection
            if self.swarm.disconnect_peer_id(peer_id).is_err() {
                tracing::warn!(%peer_id, "Attempted to disconnect peer, but it was already gone.");
            }

            // We forget it immediately so the counts are accurate for any
            // admission happening in the same tick.
            self.active_connections.remove(&peer_id);
            self.upgraded_peers.lock().unwrap().remove(&peer_id);
        } else {
            tracing::debug!("No peers available to disconnect from.");
        }
    }

    /// Informs the swarm about a new external address, if allowed.
    ///
    /// If the NetworkActor is configured with a non-empty set of public,
    /// external addresses, then those addresses are used and nothing else is
    /// allowed to go to the swarm.
    pub(crate) fn add_external_address(&mut self, address: Multiaddr) {
        if self.accept_new_external_addresses {
            self.swarm.add_external_address(address);
        }
    }

    /// Serves relay reservations only while some external address is direct.
    ///
    /// Left to itself, the relay server serves as soon as it has any external
    /// address, circuit addresses included. A node reachable only through a
    /// relay would then grant reservations it cannot honor, since a connection
    /// arriving over a circuit cannot be extended over another, and its
    /// reservation replies would carry its circuit address, from which the
    /// reserving node derives a dead two-hop address and advertises it.
    fn update_relay_server_status(&mut self) {
        let directly_reachable = self.swarm.external_addresses().any(|address| {
            !address
                .iter()
                .any(|p| matches!(p, libp2p::multiaddr::Protocol::P2pCircuit))
        });
        let status = if directly_reachable {
            libp2p::relay::Status::Enable
        } else {
            libp2p::relay::Status::Disable
        };
        if let Some(relay_server) = self.swarm.behaviour_mut().relay_server.as_mut() {
            relay_server.set_status(Some(status));
        }
    }

    /// Collects a point-in-time snapshot of the node's network stack.
    ///
    /// This method aggregates data from the internal Swarm behaviors (AutoNAT,
    /// Relay), the standard libp2p address observation, and the
    /// [`NetworkActor`]'s manual connection tracking to provide a comprehensive
    /// view of current connectivity.
    ///
    /// This is intended for use by dashboard UIs, CLI status commands, or
    /// health-check diagnostics.
    pub(crate) fn assemble_overview(&self) -> NetworkOverview {
        let nat_status = self.swarm.behaviour().autonat.nat_status();
        let mut external_addresses: VecDeque<libp2p::Multiaddr> =
            self.swarm.external_addresses().cloned().collect();
        if let Some(preferred_external_address) = self.reachability_state.external_address() {
            if !external_addresses.contains(&preferred_external_address) {
                external_addresses.push_front(preferred_external_address);
            }
        }
        let num_active_relays = self.relays.len();
        let address_book_size = self.address_book.len();
        let num_banned_peers = self.black_list.list.len();

        NetworkOverview {
            peer_id: *self.swarm.local_peer_id(),
            nat_status,
            reachability_state: self.reachability_state.clone(),
            external_addresses: external_addresses.into(),

            connection_count: self.active_connections.len(),
            connection_limit: self.max_num_peers,

            num_active_relays,

            address_book_size,
            num_banned_peers,
        }
    }

    /// Inspects the internal Kademlia routing table and logs health metrics.
    ///
    /// Kademlia is often silent. This function looks at the *state* rather than the
    /// *events*.
    pub fn check_dht_health(&mut self) {
        let mut total_peers = 0;
        let mut non_empty_buckets = 0;

        // The `kbuckets()` iterator only yields buckets that contain at least
        // one entry (peer).
        for bucket in self.swarm.behaviour_mut().kademlia.kbuckets() {
            let bucket_size = bucket.num_entries();
            if bucket_size > 0 {
                non_empty_buckets += 1;
                total_peers += bucket_size;
            }
        }

        if total_peers == 0 {
            tracing::debug!("Kademlia Health: Routing table is empty. Peer discovery is stagnant.");
        } else {
            tracing::trace!(
                "Kademlia Health: {} verified peers across {} k-buckets.",
                total_peers,
                non_empty_buckets
            );
        }
    }
}

/// Extract a readable message from a panic payload.
fn panic_message(panic: &(dyn Any + Send)) -> String {
    if let Some(message) = panic.downcast_ref::<&str>() {
        (*message).to_string()
    } else if let Some(message) = panic.downcast_ref::<String>() {
        message.clone()
    } else {
        "non-string panic payload".to_string()
    }
}

/// Trips when more than a given number of panics are recorded within a sliding
/// time window.
#[derive(Debug)]
struct PanicBreaker {
    window: Duration,
    max_panics: usize,
    timestamps: VecDeque<std::time::Instant>,
}

impl PanicBreaker {
    fn new(window: Duration, max_panics: usize) -> Self {
        Self {
            window,
            max_panics,
            timestamps: VecDeque::new(),
        }
    }

    /// Record a panic observed at `now`. Returns `true` if the breaker has
    /// tripped, i.e. if more than `max_panics` panics fall within `window`.
    fn record(&mut self, now: std::time::Instant) -> bool {
        self.timestamps.push_back(now);
        while self
            .timestamps
            .front()
            .is_some_and(|&first| now.duration_since(first) > self.window)
        {
            self.timestamps.pop_front();
        }

        self.timestamps.len() > self.max_panics
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum ActorError {
    #[error("Network channel closed unexpectedly")]
    ChannelClosed,

    #[error("Too many panics caught in the libp2p swarm within a short time")]
    RepeatedPanics,
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use libp2p::identity::Keypair;
    use neptune_consensus::block::test_helpers::invalid_empty_block;
    use neptune_consensus::block::Block;
    use neptune_wallet::wallet_entropy::WalletEntropy;
    use tokio::sync::broadcast;

    use super::*;
    use crate::application::config::cli_args;
    use crate::tests::shared::files::unit_test_path;
    use crate::tests::shared::globalstate::mock_genesis_global_state;

    #[test]
    fn panic_breaker_trips_only_on_rapid_repeats() {
        let window = Duration::from_secs(60);
        let mut breaker = PanicBreaker::new(window, 3);
        let start = std::time::Instant::now();

        // Up to `max_panics` within the window is tolerated.
        assert!(!breaker.record(start));
        assert!(!breaker.record(start + Duration::from_secs(1)));
        assert!(!breaker.record(start + Duration::from_secs(2)));

        // One more within the window trips it.
        assert!(breaker.record(start + Duration::from_secs(3)));

        // Old entries fall out of the window, so spread-out panics never trip.
        let mut slow_breaker = PanicBreaker::new(window, 3);
        for i in 0..20u64 {
            assert!(!slow_breaker.record(start + Duration::from_secs(i * 30)));
        }
    }

    async fn test_actor() -> NetworkActor {
        let network = Network::Main;
        let cli = cli_args::Args {
            network,
            ..Default::default()
        };
        let global_state_lock =
            mock_genesis_global_state(0, WalletEntropy::new_random(), cli).await;

        let (peer_task_to_main_tx, _peer_task_to_main_rx) = mpsc::channel(16);
        let (main_to_peer_broadcast_tx, _) = broadcast::channel(16);
        let (channels, _command_tx, _event_rx) =
            NetworkActorChannels::setup(peer_task_to_main_tx, main_to_peer_broadcast_tx);

        let config = NetworkConfig::default()
            .with_network(network)
            .with_subdirectory(unit_test_path());

        NetworkActor::new(
            Keypair::generate_ed25519(),
            channels,
            global_state_lock,
            config,
        )
        .expect("test actor must build")
    }

    #[tokio::test]
    async fn actor_handles_commands_while_main_loop_reads_no_events() {
        let mut actor = test_actor().await;
        let (command_tx, command_rx) = mpsc::channel(1);
        let (event_tx, _event_rx) = mpsc::unbounded_channel();
        actor.command_rx = command_rx;
        actor.event_tx = event_tx;

        for _ in 0..1_000 {
            let loop_handle = tokio::spawn(async {});
            actor
                .event_tx
                .send(NetworkEvent::NewPeerLoop { loop_handle })
                .unwrap();
        }

        let actor_task = tokio::spawn(actor.run());
        let (overview_tx, overview_rx) = tokio::sync::oneshot::channel();
        command_tx
            .send(NetworkActorCommand::GetNetworkOverview(overview_tx))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(10), overview_rx)
            .await
            .expect("actor must answer while events are unread")
            .unwrap();

        actor_task.abort();
    }

    #[tokio::test]
    async fn banning_a_peer_does_not_blacklist_its_self_declared_addresses() {
        let mut actor = test_actor().await;

        let malicious = PeerId::random();
        let observed: Multiaddr = "/ip4/203.0.113.7/tcp/9798".parse().unwrap();
        let third_parties: Vec<Multiaddr> = ["198.51.100.1", "198.51.100.2", "192.0.2.9"]
            .iter()
            .map(|ip| format!("/ip4/{ip}/tcp/9798").parse().unwrap())
            .collect();

        // The peer connects, and declares three unrelated hosts as its own.
        actor.observed_ips.record(malicious, &observed);
        actor.address_book.insert_or_update(
            malicious,
            third_parties.clone(),
            "neptune-cash/0.0.0".to_string(),
            "/neptune/-main".to_string(),
            vec![],
        );

        actor
            .handle_command(NetworkActorCommand::Ban(itertools::Either::Left(malicious)))
            .await
            .unwrap();

        assert!(
            actor
                .black_list
                .is_banned(&IpAddr::V4("203.0.113.7".parse().unwrap())),
            "the address the peer was observed at must be banned"
        );
        for third_party in &third_parties {
            let ip = ip_of(third_party).unwrap();
            assert!(
                !actor.black_list.is_banned(&ip),
                "self-declared address {ip} must not be banned"
            );
        }
    }

    #[test]
    fn kademlia_protocol_names_the_network() {
        let main = NetworkActor::kademlia_protocol(Network::Main);
        assert_eq!("/neptune/main/kad/1.0.0", main.as_ref());
        assert_ne!(main, NetworkActor::kademlia_protocol(Network::Testnet(42)));
    }

    #[tokio::test]
    async fn provider_records_from_peers_are_not_stored() {
        use libp2p::kad;
        use libp2p::kad::store::RecordStore;

        let mut actor = test_actor().await;
        let actor_address = free_localhost_tcp_address();
        actor.swarm.listen_on(actor_address.clone()).unwrap();
        let actor_id = *actor.swarm.local_peer_id();

        // Start a client that speaks Kademlia only, and let it announce
        // itself to the actor as the provider of a key.
        let mut client = libp2p::SwarmBuilder::with_new_identity()
            .with_tokio()
            .with_tcp(
                libp2p::tcp::Config::default(),
                (libp2p::tls::Config::new, libp2p::noise::Config::new),
                libp2p::yamux::Config::default,
            )
            .unwrap()
            .with_behaviour(|key| {
                let client_id = key.public().to_peer_id();
                let config = kad::Config::new(NetworkActor::kademlia_protocol(Network::Main));
                let store = kad::store::MemoryStore::new(client_id);
                kad::Behaviour::with_config(client_id, store, config)
            })
            .unwrap()
            .build();
        client.behaviour_mut().add_address(&actor_id, actor_address);
        let key = kad::RecordKey::new(b"provided by the client");
        client.behaviour_mut().start_providing(key.clone()).unwrap();

        // Drive both swarms until the actor has received the announcement.
        let announcement_received = async {
            loop {
                tokio::select! {
                    _ = client.select_next_some() => {}
                    event = actor.swarm.select_next_some() => {
                        if let SwarmEvent::Behaviour(NetworkStackEvent::Kademlia(event)) = event {
                            if let kad::Event::InboundRequest {
                                request: kad::InboundRequest::AddProvider { .. },
                            } = *event
                            {
                                break;
                            }
                        }
                    }
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(60), announcement_received)
            .await
            .expect("actor must receive the announcement");

        let kademlia = &mut actor.swarm.behaviour_mut().kademlia;
        assert!(kademlia.store_mut().providers(&key).is_empty());
    }

    #[tokio::test]
    async fn a_disconnected_peer_is_still_bannable() {
        let mut actor = test_actor().await;

        let malicious = PeerId::random();
        let observed: Multiaddr = "/ip4/203.0.113.8/tcp/9798".parse().unwrap();
        actor.observed_ips.record(malicious, &observed);
        assert!(actor.active_connections.is_empty());

        actor
            .handle_command(NetworkActorCommand::Ban(itertools::Either::Left(malicious)))
            .await
            .unwrap();

        assert!(
            actor
                .black_list
                .is_banned(&IpAddr::V4("203.0.113.8".parse().unwrap())),
            "a peer that has gone must still be bannable"
        );
    }

    /// A node under test: its actor runs in the background, and the test
    /// drives it over the command channel and watches the event channel.
    struct TestNode {
        peer_id: PeerId,
        command_tx: mpsc::Sender<NetworkActorCommand>,
        event_rx: mpsc::UnboundedReceiver<NetworkEvent>,
        main_to_peer: broadcast::Sender<MainToPeerTask>,
        _peer_to_main_rx: mpsc::Receiver<PeerTaskToMain>,
        global_state_lock: GlobalStateLock,
        task: JoinHandle<Result<(), ActorError>>,
    }

    impl TestNode {
        async fn start(
            keypair: Keypair,
            external_addresses: Vec<Multiaddr>,
            force_relay_reservation: bool,
        ) -> Self {
            let config = NetworkConfig::default().with_external_addresses(external_addresses);
            let cli = cli_args::Args::default();
            Self::start_with(keypair, config, cli, force_relay_reservation).await
        }

        async fn start_with(
            keypair: Keypair,
            config: NetworkConfig,
            cli: cli_args::Args,
            force_relay_reservation: bool,
        ) -> Self {
            let network = Network::RegTest;
            let cli = cli_args::Args { network, ..cli };
            let global_state_lock =
                mock_genesis_global_state(0, WalletEntropy::new_random(), cli).await;
            let (peer_to_main_tx, peer_to_main_rx) = mpsc::channel(16);
            let (main_to_peer_broadcast_tx, _) = broadcast::channel(16);
            let main_to_peer = main_to_peer_broadcast_tx.clone();
            let (channels, command_tx, event_rx) =
                NetworkActorChannels::setup(peer_to_main_tx, main_to_peer_broadcast_tx);
            let config = config
                .with_network(network)
                .with_subdirectory(unit_test_path());
            let peer_id = keypair.public().to_peer_id();
            let mut actor = NetworkActor::new(keypair, channels, global_state_lock.clone(), config)
                .expect("test actor must build");
            actor.force_relay_reservation = force_relay_reservation;

            Self {
                peer_id,
                command_tx,
                event_rx,
                main_to_peer,
                _peer_to_main_rx: peer_to_main_rx,
                global_state_lock,
                task: tokio::spawn(actor.run()),
            }
        }

        async fn command(&self, command: NetworkActorCommand) {
            self.command_tx.send(command).await.unwrap();
        }

        /// Dial until the node has at least `connections` peers. A dial that
        /// lands before the other side listens fails for good, so retry.
        async fn dial_until_connected(&self, address: Multiaddr, connections: usize) {
            let deadline = Instant::now() + Duration::from_secs(60);
            loop {
                self.command(NetworkActorCommand::Dial(address.clone()))
                    .await;
                for _ in 0..4 {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    if self.overview().await.connection_count >= connections {
                        return;
                    }
                }
                assert!(Instant::now() < deadline, "timed out dialing {address}");
            }
        }

        async fn overview(&self) -> NetworkOverview {
            let (tx, rx) = tokio::sync::oneshot::channel();
            self.command(NetworkActorCommand::GetNetworkOverview(tx))
                .await;
            rx.await.unwrap()
        }

        /// Poll the overview until `done` accepts it.
        async fn wait_until(&self, what: &str, done: impl Fn(&NetworkOverview) -> bool) {
            let deadline = Instant::now() + Duration::from_secs(60);
            loop {
                if done(&self.overview().await) {
                    return;
                }
                assert!(Instant::now() < deadline, "timed out waiting until {what}");
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }

        async fn wait_for_peer_loops(&mut self, count: usize) {
            for _ in 0..count {
                tokio::time::timeout(Duration::from_secs(60), self.event_rx.recv())
                    .await
                    .expect("a peer loop must start")
                    .expect("actor must still be running");
            }
        }

        /// Asserts that no peer loop starts within the given time.
        async fn assert_no_peer_loop_for(&mut self, duration: Duration) {
            assert!(
                tokio::time::timeout(duration, self.event_rx.recv())
                    .await
                    .is_err(),
                "a peer loop started"
            );
        }
    }

    fn free_localhost_tcp_address() -> Multiaddr {
        let port = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        format!("/ip4/127.0.0.1/tcp/{port}").parse().unwrap()
    }

    fn has_circuit(address: &Multiaddr) -> bool {
        address
            .iter()
            .any(|p| matches!(p, libp2p::multiaddr::Protocol::P2pCircuit))
    }

    /// A relay and a node holding a reservation on it, plus the relay's
    /// address and the circuit address at which the reserved node can be
    /// reached. If `listener` is
    /// set, the reserved node also listens directly and advertises that
    /// address, so a hole punch towards it has somewhere to land.
    async fn relay_and_reserved_node(
        reserved_keypair: Keypair,
        listener: Option<Multiaddr>,
    ) -> (TestNode, TestNode, Multiaddr, Multiaddr) {
        // The relay server only serves peers once it knows it is reachable.
        let relay_address = free_localhost_tcp_address();
        let relay = TestNode::start(
            Keypair::generate_ed25519(),
            vec![relay_address.clone()],
            false,
        )
        .await;
        relay
            .command(NetworkActorCommand::Listen(relay_address.clone()))
            .await;

        let external_addresses = listener.iter().cloned().collect();
        let reserved = TestNode::start(reserved_keypair, external_addresses, true).await;
        if let Some(listener) = listener {
            reserved
                .command(NetworkActorCommand::Listen(listener))
                .await;
        }
        reserved
            .dial_until_connected(relay_address.clone(), 1)
            .await;
        reserved
            .wait_until("the reservation is accepted", |overview| {
                overview.external_addresses.iter().any(has_circuit)
            })
            .await;

        let circuit = relay_address
            .clone()
            .with_p2p(relay.peer_id)
            .unwrap()
            .with(libp2p::multiaddr::Protocol::P2pCircuit)
            .with_p2p(reserved.peer_id)
            .unwrap();
        (relay, reserved, relay_address, circuit)
    }

    /// Two keypairs ordered so that the second node initiates handshakes
    /// towards the first, which is the direction the gateway must hold back
    /// on a relayed connection.
    fn ordered_keypairs() -> (Keypair, Keypair) {
        let dialer = Keypair::generate_ed25519();
        loop {
            let reserved = Keypair::generate_ed25519();
            if reserved.public().to_peer_id() < dialer.public().to_peer_id() {
                return (dialer, reserved);
            }
        }
    }

    /// The hole punch runs on loopback, so the direct dial trivially succeeds.
    /// What this checks is the coordination around it: a relayed connection
    /// is upgraded through DCUtR, and the peer loop comes up on the direct
    /// connection that results.
    #[tokio::test]
    async fn relayed_connection_is_upgraded_and_then_admitted() {
        let (dialer_keypair, reserved_keypair) = ordered_keypairs();
        let listener = free_localhost_tcp_address();
        let (_relay, mut reserved, relay_address, circuit) =
            relay_and_reserved_node(reserved_keypair, Some(listener)).await;

        // A node behind a NAT learns its observed address from peers before
        // it ever needs a relay. The dialer gets that head start too, since
        // DCUtR offers the dialer's observed addresses during the punch.
        let dialer_listener = free_localhost_tcp_address();
        let mut dialer =
            TestNode::start(dialer_keypair, vec![dialer_listener.clone()], false).await;
        dialer
            .command(NetworkActorCommand::Listen(dialer_listener))
            .await;
        dialer.dial_until_connected(relay_address, 1).await;
        dialer.wait_for_peer_loops(1).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        dialer.dial_until_connected(circuit, 2).await;

        // The dialer's loop with the reserved node; the reserved node's with
        // the relay and the dialer.
        dialer.wait_for_peer_loops(1).await;
        reserved.wait_for_peer_loops(2).await;

        dialer.task.abort();
        reserved.task.abort();
    }

    /// Two nodes of this version agree on bincode for their peer loops.
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn current_nodes_run_their_peer_loops_over_bincode() {
        let (dialer_keypair, listener_keypair) = ordered_keypairs();
        let listener_address = free_localhost_tcp_address();
        let mut listener =
            TestNode::start(listener_keypair, vec![listener_address.clone()], false).await;
        listener
            .command(NetworkActorCommand::Listen(listener_address.clone()))
            .await;

        let mut dialer = TestNode::start(dialer_keypair, vec![], false).await;
        dialer.dial_until_connected(listener_address, 1).await;
        dialer.wait_for_peer_loops(1).await;
        listener.wait_for_peer_loops(1).await;

        assert!(logs_contain("Spawning peer loop"));
        assert!(logs_contain("encoding=Bincode"));
        assert!(!logs_contain("encoding=Json"));

        dialer.task.abort();
        listener.task.abort();
    }

    #[tokio::test]
    async fn fully_connected_node_keeps_a_newcomers_connection_without_a_peer_loop() {
        // A node at its peer limit keeps a newcomer's connection, so that
        // Identify and Kademlia serve it, but runs no peer loop over it. The
        // newcomer keeps the connection too.
        let address = free_localhost_tcp_address();
        let config = NetworkConfig::default()
            .with_max_num_peers(1)
            .with_external_addresses(vec![address.clone()]);
        let cli = cli_args::Args::default();
        let mut node = TestNode::start_with(Keypair::generate_ed25519(), config, cli, false).await;
        node.command(NetworkActorCommand::Listen(address.clone()))
            .await;
        let mut peer = TestNode::start(Keypair::generate_ed25519(), vec![], false).await;
        peer.dial_until_connected(address.clone(), 1).await;
        peer.wait_for_peer_loops(1).await;
        node.wait_for_peer_loops(1).await;

        // The newcomer's peer loop starts, and ends on the refusal.
        let mut newcomer = TestNode::start(Keypair::generate_ed25519(), vec![], false).await;
        newcomer.dial_until_connected(address, 1).await;
        newcomer.wait_for_peer_loops(1).await;
        node.assert_no_peer_loop_for(Duration::from_secs(3)).await;
        assert_eq!(2, node.overview().await.connection_count);
        assert_eq!(1, newcomer.overview().await.connection_count);

        node.task.abort();
        peer.task.abort();
        newcomer.task.abort();
    }

    #[tokio::test]
    async fn new_node_finds_peers_through_a_fully_connected_node() {
        // A new node that only reaches a node at its peer limit still finds
        // peers: the fully-connected node answers its Kademlia query, and the
        // new node connects to those peers.

        let network = Network::RegTest;
        let full_address = free_localhost_tcp_address();
        let config = NetworkConfig::default()
            .with_max_num_peers(1)
            .with_external_addresses(vec![full_address.clone()]);
        let cli = cli_args::Args::default();
        let mut full = TestNode::start_with(Keypair::generate_ed25519(), config, cli, false).await;
        full.command(NetworkActorCommand::Listen(full_address.clone()))
            .await;
        let block = invalid_empty_block(&Block::genesis(network), network);
        full.global_state_lock.set_new_tip(block).await.unwrap();

        let peer_address = free_localhost_tcp_address();
        let mut peer = TestNode::start(
            Keypair::generate_ed25519(),
            vec![peer_address.clone()],
            false,
        )
        .await;
        peer.command(NetworkActorCommand::Listen(peer_address))
            .await;
        peer.dial_until_connected(full_address.clone(), 1).await;
        peer.wait_for_peer_loops(1).await;
        full.wait_for_peer_loops(1).await;

        // Expect two peer loops on the newcomer: one with the full node, which
        // refuses it at once, and one with the peer, whose address the
        // newcomer learns from the full node's Kademlia.
        let mut newcomer = TestNode::start(Keypair::generate_ed25519(), vec![], false).await;
        newcomer.dial_until_connected(full_address, 1).await;
        newcomer.wait_for_peer_loops(2).await;
        peer.wait_for_peer_loops(1).await;

        // Long enough for a close of the refused connection to have been
        // received.
        full.assert_no_peer_loop_for(Duration::from_secs(3)).await;
        assert_eq!(2, newcomer.overview().await.connection_count);
        assert_eq!(2, full.overview().await.connection_count);

        // The refused loop is gone from the peer map, the libp2p connection is
        // not.
        assert_eq!(1, newcomer.global_state_lock.peers().len());

        full.task.abort();
        peer.task.abort();
        newcomer.task.abort();
    }

    #[tokio::test]
    async fn node_refusing_incoming_refuses_inbound_peer_loops() {
        let address = free_localhost_tcp_address();
        let cli = cli_args::Args {
            no_incoming: true,
            ..Default::default()
        };
        let config = NetworkConfig::default().with_external_addresses(vec![address.clone()]);
        let mut node = TestNode::start_with(Keypair::generate_ed25519(), config, cli, false).await;
        node.command(NetworkActorCommand::Listen(address.clone()))
            .await;

        // The refused connection is closed too fast to observe, so dial a
        // few times and look for what must not happen.
        let dialer = TestNode::start(Keypair::generate_ed25519(), vec![], false).await;
        for _ in 0..5 {
            dialer
                .command(NetworkActorCommand::Dial(address.clone()))
                .await;
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        node.assert_no_peer_loop_for(Duration::from_secs(1)).await;
        assert_eq!(0, node.overview().await.connection_count);

        node.task.abort();
        dialer.task.abort();
    }

    #[tokio::test]
    async fn restricted_node_runs_loops_with_listed_peers_only() {
        let listed_address = free_localhost_tcp_address();
        let mut listed = TestNode::start(
            Keypair::generate_ed25519(),
            vec![listed_address.clone()],
            false,
        )
        .await;
        listed
            .command(NetworkActorCommand::Listen(listed_address.clone()))
            .await;
        let other_address = free_localhost_tcp_address();
        let other = TestNode::start(
            Keypair::generate_ed25519(),
            vec![other_address.clone()],
            false,
        )
        .await;
        other
            .command(NetworkActorCommand::Listen(other_address.clone()))
            .await;

        let cli = cli_args::Args {
            restrict_peers_to_list: true,
            ..Default::default()
        };
        let config = NetworkConfig::default().with_cli_peers(vec![listed_address.clone()]);
        let mut node = TestNode::start_with(Keypair::generate_ed25519(), config, cli, false).await;
        node.dial_until_connected(listed_address, 1).await;
        node.wait_for_peer_loops(1).await;
        listed.wait_for_peer_loops(1).await;

        // The unlisted peer's connection is closed too fast to observe, so
        // dial a few times and look for what must not happen.
        for _ in 0..5 {
            node.command(NetworkActorCommand::Dial(other_address.clone()))
                .await;
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        node.assert_no_peer_loop_for(Duration::from_secs(1)).await;
        assert_eq!(1, node.overview().await.connection_count);

        node.task.abort();
        listed.task.abort();
        other.task.abort();
    }

    #[tokio::test]
    async fn ended_peer_loop_closes_its_connection() {
        let listener_address = free_localhost_tcp_address();
        let mut listener = TestNode::start(
            Keypair::generate_ed25519(),
            vec![listener_address.clone()],
            false,
        )
        .await;
        listener
            .command(NetworkActorCommand::Listen(listener_address.clone()))
            .await;
        let mut dialer = TestNode::start(Keypair::generate_ed25519(), vec![], false).await;
        dialer.dial_until_connected(listener_address, 1).await;
        dialer.wait_for_peer_loops(1).await;
        listener.wait_for_peer_loops(1).await;

        listener
            .main_to_peer
            .send(MainToPeerTask::Disconnect(dialer.peer_id))
            .unwrap();
        listener
            .wait_until("the connection is closed", |overview| {
                overview.connection_count == 0
            })
            .await;
        dialer
            .wait_until("the connection is closed", |overview| {
                overview.connection_count == 0
            })
            .await;

        dialer.task.abort();
        listener.task.abort();
    }

    /// Without a direct address to punch towards, the hole punch fails and
    /// the relayed connection is closed. A relayed connection must never
    /// carry a peer loop.
    #[tokio::test]
    async fn relayed_connection_alone_admits_no_peer_loop() {
        let (dialer_keypair, reserved_keypair) = ordered_keypairs();
        let (_relay, mut reserved, _relay_address, circuit) =
            relay_and_reserved_node(reserved_keypair, None).await;

        let mut dialer = TestNode::start(dialer_keypair, vec![], false).await;
        dialer.command(NetworkActorCommand::Dial(circuit)).await;

        // Both have a peer loop with the relay, and must get no other.
        reserved.wait_for_peer_loops(1).await;
        dialer.wait_for_peer_loops(1).await;
        reserved
            .assert_no_peer_loop_for(Duration::from_secs(5))
            .await;
        dialer.assert_no_peer_loop_for(Duration::from_secs(1)).await;

        // The failed punch left only the connection to the relay.
        dialer
            .wait_until("the relayed connection is closed", |overview| {
                overview.connection_count == 1
            })
            .await;

        dialer.task.abort();
        reserved.task.abort();
    }

    /// A node reachable only through a relay cannot relay for others: a
    /// connection arriving at it over a circuit cannot be extended over a
    /// second one. Were it to accept reservations anyway, its reservation
    /// replies would hand out its own circuit address, from which the
    /// reserving node derives a dead two-hop circuit address.
    #[tokio::test]
    async fn node_reachable_only_through_a_relay_serves_no_reservations() {
        let (_relay, relayed, _relay_address, _circuit) =
            relay_and_reserved_node(Keypair::generate_ed25519(), None).await;

        // The candidate is directly connected to the relayed node, so it has
        // a direct address on which it could request a reservation there.
        let candidate_address = free_localhost_tcp_address();
        let candidate = TestNode::start(
            Keypair::generate_ed25519(),
            vec![candidate_address.clone()],
            true,
        )
        .await;
        candidate
            .command(NetworkActorCommand::Listen(candidate_address.clone()))
            .await;
        relayed.dial_until_connected(candidate_address, 2).await;

        // The candidate may learn of the relay and reserve there; that is
        // fine. It must not hold a reservation with the relayed node.
        let relayed_by = |address: &Multiaddr, relay: PeerId| {
            address.iter().tuple_windows().any(|(a, b)| {
                a == libp2p::multiaddr::Protocol::P2p(relay)
                    && b == libp2p::multiaddr::Protocol::P2pCircuit
            })
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let overview = candidate.overview().await;
            assert!(
                !overview
                    .external_addresses
                    .iter()
                    .any(|address| relayed_by(address, relayed.peer_id)),
                "relayed node granted a reservation: {:?}",
                overview.external_addresses
            );
            tokio::time::sleep(Duration::from_millis(250)).await;
        }

        candidate.task.abort();
        relayed.task.abort();
    }

    /// Regression test for the two-hop circuit addresses seen on mainnet, of
    /// the form `<relay>/p2p-circuit/p2p/<relayed>/p2p-circuit/p2p/<node>`.
    /// They are dead, yet Identify and Kademlia spread them, bloating DHT
    /// responses. An outside observer records everything a node advertises
    /// while it seeks a relay, with both a public relay and a node reachable
    /// only through that relay on offer.
    #[tokio::test]
    async fn node_never_advertises_a_two_hop_circuit_address() {
        let (_relay, relayed, _relay_address, _circuit) =
            relay_and_reserved_node(Keypair::generate_ed25519(), None).await;

        let candidate_address = free_localhost_tcp_address();
        let candidate = TestNode::start(
            Keypair::generate_ed25519(),
            vec![candidate_address.clone()],
            true,
        )
        .await;
        candidate
            .command(NetworkActorCommand::Listen(candidate_address.clone()))
            .await;
        relayed
            .dial_until_connected(candidate_address.clone(), 2)
            .await;

        // The observer speaks only Identify, so the candidate closes the
        // connection when the handshake times out. Redial whenever it does.
        let mut observer = libp2p::SwarmBuilder::with_new_identity()
            .with_tokio()
            .with_tcp(
                libp2p::tcp::Config::default(),
                libp2p::noise::Config::new,
                libp2p::yamux::Config::default,
            )
            .unwrap()
            .with_behaviour(|key| {
                libp2p::identify::Behaviour::new(libp2p::identify::Config::new(
                    NetworkActor::protocol_version(Network::RegTest),
                    key.public(),
                ))
            })
            .unwrap()
            .build();
        let target = candidate_address.with_p2p(candidate.peer_id).unwrap();
        observer.dial(target.clone()).unwrap();

        // Watch until the candidate advertises a relay reservation, which
        // shows that the observer sees circuit addresses at all, and then a
        // little longer to catch any further reservation.
        let num_circuits = |address: &Multiaddr| {
            address
                .iter()
                .filter(|p| matches!(p, libp2p::multiaddr::Protocol::P2pCircuit))
                .count()
        };
        let mut deadline = Instant::now() + Duration::from_secs(20);
        let mut seen_reservation = false;
        while let Ok(event) = tokio::time::timeout_at(deadline, observer.select_next_some()).await {
            match event {
                SwarmEvent::Behaviour(libp2p::identify::Event::Received { info, .. }) => {
                    for address in &info.listen_addrs {
                        assert!(
                            num_circuits(address) < 2,
                            "two-hop circuit address advertised: {address}"
                        );
                    }
                    if !seen_reservation && info.listen_addrs.iter().any(has_circuit) {
                        seen_reservation = true;
                        deadline = Instant::now() + Duration::from_secs(3);
                    }
                }
                SwarmEvent::ConnectionClosed {
                    num_established: 0, ..
                }
                | SwarmEvent::OutgoingConnectionError { .. } => {
                    let _ = observer.dial(target.clone());
                }
                _ => {}
            }
        }
        assert!(
            seen_reservation,
            "candidate never advertised a relay reservation"
        );

        candidate.task.abort();
        relayed.task.abort();
    }
}
