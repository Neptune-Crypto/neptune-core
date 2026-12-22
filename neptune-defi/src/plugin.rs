//! The protocol between `neptune-defi` and its plugins.
//!
//! A plugin connects to `neptune-defi` over TCP and the two exchange JSON
//! objects, one per line. They begin with a handshake, in which each proves to
//! the other that it knows the plugin cookie, which only the user who started
//! `neptune-defi` can read. The cookie itself is never sent.
//!
//! ```text
//! plugin                                            neptune-defi
//!    |-- hello: name, protocol, nonce, subscribe ----->|
//!    |<- challenge: protocol, nonce, rpc, proof -------|
//!    |-- proof --------------------------------------->|
//!    |<- welcome --------------------------------------|
//!    |<- notifications --------------------------------|
//! ```
//!
//! The proofs are HMAC-SHA256 under the cookie, of these lines of text, joined
//! by newlines, with the nonces in lowercase hex:
//!
//! - `neptune-defi`'s: `neptune-defi`, the plugin's nonce, `neptune-defi`'s
//!   nonce, `neptune-defi`'s address and port on this connection, and `rpc`,
//!   where `neptune-core` serves JSON-RPC;
//! - the plugin's: `neptune-plugin`, the same two nonces, and the same address
//!   and port.
//!
//! Each side takes the address and port from its own end of the connection. So
//! a process that listens elsewhere and forwards the handshake to
//! `neptune-defi` is found out. The messages after the handshake are neither
//! encrypted nor authenticated.
//!
//! `neptune-defi` refuses a plugin that does not complete the handshake in
//! time, and closes the connection. After the welcome it sends every
//! notification of a kind the plugin subscribed to.
//!
//! A notification is a hint, not a fact: it says that something happened and
//! names it, and a plugin reads what it names from `neptune-core`.

use std::fmt;
use std::io;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::path::Path;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use hmac::Hmac;
use hmac::Mac;
use neptune_primitives::data_directory::DataDirectory;
use serde::Deserialize;
use serde::Serialize;
use sha2::Sha256;
use tasm_lib::prelude::Digest;
use tokio::io::AsyncBufRead;
use tokio::io::AsyncBufReadExt;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWrite;
use tokio::io::AsyncWriteExt;
use tokio::io::BufReader;
use tokio::io::Lines;
use tokio::net::TcpStream;

use crate::cookie::Cookie;

/// The version of this protocol. A plugin states the version it speaks, and
/// `neptune-defi` refuses any other.
pub const PROTOCOL_VERSION: u32 = 2;

/// Where `neptune-defi` listens for plugins unless told otherwise. The port is
/// the first one after those `neptune-core` uses by default.
pub const DEFAULT_ADDRESS: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 9802);

/// The name of the file holding the plugin cookie, in `neptune-core`'s data
/// directory for the network it runs on.
///
/// `neptune-defi` writes a new random cookie there every time it starts, and
/// only the user who started it can read the file. A plugin and `neptune-defi`
/// prove to each other that they know it.
pub const COOKIE_FILE_NAME: &str = ".defi-plugin-cookie";

/// The number of bytes in a plugin cookie.
pub const COOKIE_LENGTH: usize = 32;

/// 32 random bytes that one side of a handshake picks and uses once, so that no
/// proof of an earlier handshake is valid in this one.
pub type Nonce = [u8; 32];

/// A proof of knowing the cookie.
pub type Proof = [u8; 32];

/// How long a plugin has, after connecting, to complete the handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// The most bytes of a plugin's handshake that `neptune-defi` reads.
const MAX_HANDSHAKE_LENGTH: u64 = 64 * 1024;

/// The plugin cookie's file in `data_directory`: next to `neptune-core`'s own
/// RPC cookie.
pub fn cookie_path(data_directory: &DataDirectory) -> PathBuf {
    data_directory
        .rpc_cookie_file_path()
        .with_file_name(COOKIE_FILE_NAME)
}

/// `cookie` in lowercase hex, two digits per byte.
pub fn cookie_hex(cookie: &[u8]) -> String {
    cookie.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// What a notification is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// A new tip; the id is the block's hash.
    Block,

    /// A transaction entered the mempool; the id is its transaction id.
    Tx,

    /// The node adopted a block proposal; the id is the hash of its body.
    Proposal,
}

impl Kind {
    pub const ALL: [Kind; 3] = [Kind::Block, Kind::Tx, Kind::Proposal];
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Kind::Block => "block",
            Kind::Tx => "tx",
            Kind::Proposal => "proposal",
        };
        write!(f, "{name}")
    }
}

impl FromStr for Kind {
    type Err = ();

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Kind::ALL
            .into_iter()
            .find(|kind| kind.to_string() == name)
            .ok_or(())
    }
}

/// One notification: what happened, and the id of what it happened to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notification {
    pub kind: Kind,
    #[serde(with = "digest_hex")]
    pub id: Digest,
}

impl fmt::Display for Notification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.kind, self.id.to_hex())
    }
}

impl FromStr for Notification {
    type Err = ();

    /// Parse `<kind> <id>`, with the id in hex, as [`Display`](fmt::Display)
    /// writes it.
    fn from_str(line: &str) -> Result<Self, Self::Err> {
        let (kind, id) = line.split_once(' ').ok_or(())?;
        Ok(Notification {
            kind: kind.parse()?,
            id: Digest::try_from_hex(id).map_err(|_| ())?,
        })
    }
}

/// A plugin's first message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    /// What the plugin calls itself, for `neptune-defi`'s log.
    pub name: String,

    /// The protocol version the plugin speaks.
    pub protocol: u32,

    /// The plugin's nonce, in hex.
    #[serde(with = "bytes_hex")]
    pub nonce: Nonce,

    /// The kinds of notification the plugin wants.
    pub subscribe: Vec<Kind>,
}

/// `neptune-defi`'s answer to a [`Hello`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Challenge {
    /// The protocol version `neptune-defi` speaks.
    pub protocol: u32,

    /// `neptune-defi`'s nonce, in hex.
    #[serde(with = "bytes_hex")]
    pub nonce: Nonce,

    /// Where `neptune-core` serves JSON-RPC.
    pub rpc: SocketAddr,

    /// The proof that `neptune-defi` knows the cookie, in hex.
    #[serde(with = "bytes_hex")]
    pub proof: Proof,
}

/// What both sides of a handshake prove their knowledge of the cookie over.
#[derive(Debug, Clone, Copy)]
struct Transcript<'a> {
    cookie: &'a Cookie,
    plugin_nonce: Nonce,
    defi_nonce: Nonce,

    /// `neptune-defi`'s end of the connection.
    address: SocketAddr,
}

impl Transcript<'_> {
    /// The MAC of `role`, the nonces, the address and `rest`, one per line. No
    /// part contains a newline, so different inputs give different texts.
    fn mac(&self, role: &str, rest: &str) -> Hmac<Sha256> {
        let text = format!(
            "{role}\n{}\n{}\n{}{rest}",
            cookie_hex(&self.plugin_nonce),
            cookie_hex(&self.defi_nonce),
            self.address,
        );
        <Hmac<Sha256> as Mac>::new_from_slice(self.cookie)
            .expect("HMAC takes a key of any length")
            .chain_update(text)
    }

    /// The MAC with which `neptune-defi` proves that it knows the cookie, and
    /// that `neptune-core` serves JSON-RPC on `rpc`.
    fn of_defi(&self, rpc: SocketAddr) -> Hmac<Sha256> {
        self.mac("neptune-defi", &format!("\n{rpc}"))
    }

    /// The MAC with which the plugin proves that it knows the cookie.
    fn of_plugin(&self) -> Hmac<Sha256> {
        self.mac("neptune-plugin", "")
    }
}

/// A message from a plugin to `neptune-defi`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FromPlugin {
    Hello(Hello),

    /// The proof that the plugin knows the cookie, in hex, which answers a
    /// [`Challenge`].
    Proof(#[serde(with = "bytes_hex")] Proof),
}

/// A message from `neptune-defi` to a plugin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ToPlugin {
    Challenge(Challenge),

    /// The plugin's proof is right, and the notifications follow.
    Welcome {},

    /// The plugin is refused, for the reason given, and the connection
    /// closes.
    Refused(String),

    Notification(Notification),

    /// The plugin fell behind and this many notifications for it were
    /// dropped, oldest first. Notifications are hints, so a plugin catches up
    /// by reading the state of the node rather than by replaying them.
    Lagged(u64),
}

/// Why a plugin could not connect, or lost its connection.
#[derive(Debug)]
pub enum ConnectError {
    /// The cookie could not be read, or the connection failed.
    Io(io::Error),

    /// `neptune-defi` refused the plugin, for the reason given.
    Refused(String),

    /// What listens on this address did not prove that it knows the cookie, so
    /// it is not the `neptune-defi` that wrote the cookie.
    WrongCookie(SocketAddr),

    /// `neptune-defi` sent something this protocol does not allow at that
    /// point.
    Protocol(String),
}

impl fmt::Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "{error}"),
            Self::Refused(reason) => write!(f, "neptune-defi refused the plugin: {reason}"),
            Self::WrongCookie(address) => write!(
                f,
                "what listens on {address} does not know the plugin cookie in this data \
                 directory, so it is not the neptune-defi that uses the directory"
            ),
            Self::Protocol(message) => write!(f, "protocol violation: {message}"),
        }
    }
}

impl std::error::Error for ConnectError {}

impl From<io::Error> for ConnectError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// What a welcomed plugin is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Notification(Notification),

    /// See [`ToPlugin::Lagged`].
    Lagged(u64),
}

/// A plugin's connection to `neptune-defi`, after the welcome.
#[derive(Debug)]
pub struct Connection {
    rpc: SocketAddr,
    lines: Lines<BufReader<TcpStream>>,
}

/// Connect to the `neptune-defi` listening on `address`, as the plugin `name`,
/// for the notifications of the kinds in `subscribe`.
///
/// The cookie is read from `cookie_path`, which [`cookie_path`] gives for the
/// data directory `neptune-core` runs with. The result is a connection if and
/// only if what listens on `address` proves that it knows the cookie, and then
/// welcomes the plugin.
pub async fn connect(
    address: SocketAddr,
    cookie_path: &Path,
    name: &str,
    subscribe: Vec<Kind>,
) -> Result<Connection, ConnectError> {
    let cookie: Cookie = tokio::fs::read(cookie_path)
        .await?
        .try_into()
        .map_err(|_| io::Error::other("the plugin cookie's file does not hold 32 bytes"))?;
    let nonce = rand::random();

    let mut lines = BufReader::new(TcpStream::connect(address).await?).lines();
    let address = lines.get_ref().get_ref().peer_addr()?;
    let hello = FromPlugin::Hello(Hello {
        name: name.to_owned(),
        protocol: PROTOCOL_VERSION,
        nonce,
        subscribe,
    });
    send(lines.get_mut().get_mut(), &hello).await?;

    let challenge = match receive_in_handshake(&mut lines).await? {
        ToPlugin::Challenge(challenge) => challenge,
        other => return Err(out_of_place("a challenge", &other)),
    };
    let transcript = Transcript {
        cookie: &cookie,
        plugin_nonce: nonce,
        defi_nonce: challenge.nonce,
        address,
    };
    transcript
        .of_defi(challenge.rpc)
        .verify_slice(&challenge.proof)
        .map_err(|_| ConnectError::WrongCookie(address))?;

    let proof = transcript.of_plugin().finalize().into_bytes().into();
    send(lines.get_mut().get_mut(), &FromPlugin::Proof(proof)).await?;
    match receive_in_handshake(&mut lines).await? {
        ToPlugin::Welcome {} => Ok(Connection {
            rpc: challenge.rpc,
            lines,
        }),
        other => Err(out_of_place("a welcome", &other)),
    }
}

/// The next message of a handshake, unless it is a refusal.
async fn receive_in_handshake(
    lines: &mut Lines<BufReader<TcpStream>>,
) -> Result<ToPlugin, ConnectError> {
    match receive(lines).await? {
        Some(ToPlugin::Refused(reason)) => Err(ConnectError::Refused(reason)),
        Some(message) => Ok(message),
        None => Err(ConnectError::Protocol(
            "the connection closed before a welcome".to_owned(),
        )),
    }
}

fn out_of_place(expected: &str, got: &ToPlugin) -> ConnectError {
    ConnectError::Protocol(format!("expected {expected}, got {got:?}"))
}

/// `neptune-defi`'s side of the handshake with the plugin on `stream`, which it
/// tells that `neptune-core` serves JSON-RPC on `rpc`.
///
/// The result is the plugin's hello if and only if the plugin speaks this
/// protocol and proves in time that it knows `cookie`; it is then welcomed.
/// Otherwise it is refused, for the reason returned.
pub async fn admit(
    stream: &mut TcpStream,
    cookie: &Cookie,
    rpc: SocketAddr,
) -> Result<Hello, String> {
    let admitted = tokio::time::timeout(HANDSHAKE_TIMEOUT, check(stream, cookie, rpc))
        .await
        .unwrap_or_else(|_| Err("no handshake within 5 seconds".to_owned()));
    let answer = match &admitted {
        Ok(_) => ToPlugin::Welcome {},
        Err(reason) => ToPlugin::Refused(reason.clone()),
    };
    let sent = send(stream, &answer).await;

    let hello = admitted?;
    sent.map_err(|error| error.to_string())?;
    Ok(hello)
}

/// Challenge the plugin on `stream`, and check its proof.
async fn check(stream: &mut TcpStream, cookie: &Cookie, rpc: SocketAddr) -> Result<Hello, String> {
    let address = stream.local_addr().map_err(|error| error.to_string())?;
    let (read, mut write) = stream.split();
    // A plugin sends nothing after its proof until it is welcomed, so dropping
    // the reader loses nothing.
    let mut read = BufReader::new(read.take(MAX_HANDSHAKE_LENGTH));

    let hello = match read_message(&mut read).await {
        Ok(FromPlugin::Hello(hello)) => hello,
        Ok(FromPlugin::Proof(_)) => return Err("not a hello: a proof".to_owned()),
        Err(error) => return Err(format!("not a hello: {error}")),
    };
    if hello.protocol != PROTOCOL_VERSION {
        return Err(format!(
            "protocol {} is not supported; neptune-defi speaks {PROTOCOL_VERSION}",
            hello.protocol
        ));
    }

    let transcript = Transcript {
        cookie,
        plugin_nonce: hello.nonce,
        defi_nonce: rand::random(),
        address,
    };
    let challenge = ToPlugin::Challenge(Challenge {
        protocol: PROTOCOL_VERSION,
        nonce: transcript.defi_nonce,
        rpc,
        proof: transcript.of_defi(rpc).finalize().into_bytes().into(),
    });
    send(&mut write, &challenge)
        .await
        .map_err(|error| error.to_string())?;

    let proof = match read_message(&mut read).await {
        Ok(FromPlugin::Proof(proof)) => proof,
        Ok(FromPlugin::Hello(_)) => return Err("not a proof: a hello".to_owned()),
        Err(error) => return Err(format!("not a proof: {error}")),
    };
    transcript
        .of_plugin()
        .verify_slice(&proof)
        .map_err(|_| "wrong cookie".to_owned())?;

    Ok(hello)
}

/// The next line from a plugin, as a message.
async fn read_message(read: &mut (impl AsyncBufRead + Unpin)) -> Result<FromPlugin, String> {
    let mut line = String::new();
    read.read_line(&mut line)
        .await
        .map_err(|error| error.to_string())?;
    serde_json::from_str(&line).map_err(|error| error.to_string())
}

/// Write `message` as one line of JSON.
pub async fn send(
    write: &mut (impl AsyncWrite + Unpin),
    message: &impl Serialize,
) -> io::Result<()> {
    let mut line = serde_json::to_string(message).expect("a message serializes");
    line.push('\n');
    write.write_all(line.as_bytes()).await
}

impl Connection {
    /// Where `neptune-core` serves JSON-RPC.
    pub fn rpc(&self) -> SocketAddr {
        self.rpc
    }

    /// The next notification or lag notice, or `None` once `neptune-defi`
    /// closes the connection.
    pub async fn next(&mut self) -> Result<Option<Event>, ConnectError> {
        match receive(&mut self.lines).await? {
            Some(ToPlugin::Notification(notification)) => {
                Ok(Some(Event::Notification(notification)))
            }
            Some(ToPlugin::Lagged(dropped)) => Ok(Some(Event::Lagged(dropped))),
            Some(other) => Err(ConnectError::Protocol(format!(
                "expected a notification, got {other:?}"
            ))),
            None => Ok(None),
        }
    }
}

/// The next message, or `None` once the connection is closed.
async fn receive(
    lines: &mut Lines<BufReader<TcpStream>>,
) -> Result<Option<ToPlugin>, ConnectError> {
    let Some(line) = lines.next_line().await? else {
        return Ok(None);
    };
    serde_json::from_str(&line)
        .map(Some)
        .map_err(|error| ConnectError::Protocol(format!("{error}: {line}")))
}

/// 32 bytes as 64 digits of lowercase hex.
mod bytes_hex {
    use serde::de::Error;
    use serde::Deserialize;
    use serde::Deserializer;
    use serde::Serializer;

    pub(super) fn serialize<S: Serializer>(
        bytes: &[u8; 32],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&super::cookie_hex(bytes))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<[u8; 32], D::Error> {
        let hex = String::deserialize(deserializer)?;
        if hex.len() != 64 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(D::Error::custom("not 32 bytes in hex"));
        }
        let mut bytes = [0; 32];
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(D::Error::custom)?;
        }
        Ok(bytes)
    }
}

mod digest_hex {
    use serde::de::Error;
    use serde::Deserialize;
    use serde::Deserializer;
    use serde::Serializer;
    use tasm_lib::prelude::Digest;

    pub(super) fn serialize<S: Serializer>(
        digest: &Digest,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&digest.to_hex())
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Digest, D::Error> {
        let hex = String::deserialize(deserializer)?;
        Digest::try_from_hex(&hex).map_err(D::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use proptest_arbitrary_interop::arb;
    use test_strategy::proptest;

    use super::*;

    #[proptest]
    fn a_notification_reads_back_from_its_line(
        #[strategy(arb())] id: Digest,
        #[strategy(0..3_usize)] kind: usize,
    ) {
        let notification = Notification {
            kind: Kind::ALL[kind],
            id,
        };
        assert_eq!(Ok(notification), notification.to_string().parse());
    }

    #[test]
    fn lines_that_are_not_notifications_are_refused() {
        let hex = Digest::default().to_hex();
        for line in [
            String::new(),
            "block".to_owned(),
            hex.clone(),
            format!("blocks {hex}"),
            format!("Block {hex}"),
            format!("block  {hex}"),
            format!("block {hex} extra"),
            format!("block {}", &hex[1..]),
            format!("block {}g", &hex[1..]),
        ] {
            assert_eq!(Err(()), line.parse::<Notification>(), "{line:?}");
        }
    }

    /// The JSON a plugin in any language reads and writes: one object per
    /// message, named by its kind, with digests in hex.
    #[test]
    fn messages_have_the_documented_json_form() {
        let id = Digest::default();
        let hex = id.to_hex();
        for (message, json) in [
            (
                ToPlugin::Notification(Notification {
                    kind: Kind::Block,
                    id,
                }),
                format!(r#"{{"notification":{{"kind":"block","id":"{hex}"}}}}"#),
            ),
            (ToPlugin::Lagged(3), r#"{"lagged":3}"#.to_owned()),
            (
                ToPlugin::Refused("no".to_owned()),
                r#"{"refused":"no"}"#.to_owned(),
            ),
            (
                ToPlugin::Challenge(Challenge {
                    protocol: 2,
                    nonce: [0x0a; 32],
                    rpc: "127.0.0.1:9797".parse().unwrap(),
                    proof: [0xf0; 32],
                }),
                format!(
                    r#"{{"challenge":{{"protocol":2,"nonce":"{}","rpc":"127.0.0.1:9797","proof":"{}"}}}}"#,
                    "0a".repeat(32),
                    "f0".repeat(32),
                ),
            ),
            (ToPlugin::Welcome {}, r#"{"welcome":{}}"#.to_owned()),
        ] {
            assert_eq!(json, serde_json::to_string(&message).unwrap());
            assert_eq!(message, serde_json::from_str(&json).unwrap());
        }

        let hello = FromPlugin::Hello(Hello {
            name: "sofun".to_owned(),
            protocol: 2,
            nonce: [0x0a; 32],
            subscribe: vec![Kind::Block, Kind::Proposal],
        });
        for (message, json) in [
            (
                hello,
                format!(
                    r#"{{"hello":{{"name":"sofun","protocol":2,"nonce":"{}","subscribe":["block","proposal"]}}}}"#,
                    "0a".repeat(32)
                ),
            ),
            (
                FromPlugin::Proof([0xf0; 32]),
                format!(r#"{{"proof":"{}"}}"#, "f0".repeat(32)),
            ),
        ] {
            assert_eq!(json, serde_json::to_string(&message).unwrap());
            assert_eq!(message, serde_json::from_str(&json).unwrap());
        }
    }

    #[test]
    fn a_proof_is_64_digits_of_hex() {
        for proof in [
            "0".repeat(63),
            "0".repeat(65),
            "g".repeat(64),
            "\u{e9}".repeat(32),
        ] {
            let json = format!(r#"{{"proof":"{proof}"}}"#);
            assert!(serde_json::from_str::<FromPlugin>(&json).is_err(), "{json}");
        }
    }

    /// The values are those of Python's `hmac` for the texts that the module's
    /// documentation gives.
    #[test]
    fn the_proofs_equal_fixed_vectors() {
        let cookie = std::array::from_fn(|i| i as u8);
        let transcript = Transcript {
            cookie: &cookie,
            plugin_nonce: [0x11; 32],
            defi_nonce: [0x22; 32],
            address: "127.0.0.1:9802".parse().unwrap(),
        };
        let hex = |mac: Hmac<Sha256>| cookie_hex(&mac.finalize().into_bytes());
        assert_eq!(
            "de8b784142defe90ae8ff7f82577dfe5ed7e366e07768a89903ca21f7d035187",
            hex(transcript.of_defi("127.0.0.1:9797".parse().unwrap()))
        );
        assert_eq!(
            "7c9d7cdddcf2c2a84266b981e31c83823b319300e3f3dcd5847618eb7cde3b28",
            hex(transcript.of_plugin())
        );
    }

    #[test]
    fn cookie_hex_is_lowercase_and_two_digits_per_byte() {
        assert_eq!("0aff00", cookie_hex(&[0x0a, 0xff, 0x00]));
        assert_eq!(2 * COOKIE_LENGTH, cookie_hex(&[7; COOKIE_LENGTH]).len());
    }

    mod connect {
        use tokio::net::TcpListener;

        use super::*;

        const RPC: &str = "127.0.0.1:9797";

        /// A cookie file in a directory of its own, and its cookie.
        fn cookie_file() -> (PathBuf, Cookie) {
            let path = std::env::temp_dir()
                .join("neptune-defi-connect-tests")
                .join(format!("{:016x}", rand::random::<u64>()))
                .join(COOKIE_FILE_NAME);
            let cookie = crate::cookie::write(&path).unwrap();
            (path, cookie)
        }

        /// Everything a stand-in for `neptune-defi` received, line by line.
        type Received = tokio::task::JoinHandle<Vec<String>>;

        /// A stand-in for `neptune-defi` that takes one connection. It answers
        /// the first line, a hello, with what `answer` makes of it and of the
        /// stand-in's address, and the second line, if one comes, with
        /// `replies`. Then it closes the connection.
        async fn stand_in(
            answer: impl FnOnce(Hello, SocketAddr) -> ToPlugin + Send + 'static,
            replies: Vec<String>,
        ) -> (SocketAddr, Received) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let task = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let (read, mut write) = stream.into_split();
                let mut lines = BufReader::new(read).lines();
                let hello = lines.next_line().await.unwrap().unwrap();
                let mut received = vec![hello.clone()];
                let FromPlugin::Hello(hello) = serde_json::from_str(&hello).unwrap() else {
                    panic!("not a hello: {hello}");
                };
                send(&mut write, &answer(hello, address)).await.unwrap();
                if let Ok(Some(line)) = lines.next_line().await {
                    received.push(line);
                    for reply in replies {
                        let line = format!("{reply}\n");
                        write.write_all(line.as_bytes()).await.unwrap();
                    }
                }
                received
            });
            (address, task)
        }

        /// The challenge that `neptune-defi` gives for `hello` if it knows
        /// `cookie` and listens on `address`.
        fn challenge(cookie: &Cookie, hello: &Hello, address: SocketAddr) -> Challenge {
            let nonce = rand::random();
            let rpc = RPC.parse().unwrap();
            let transcript = Transcript {
                cookie,
                plugin_nonce: hello.nonce,
                defi_nonce: nonce,
                address,
            };
            Challenge {
                protocol: PROTOCOL_VERSION,
                nonce,
                rpc,
                proof: transcript.of_defi(rpc).finalize().into_bytes().into(),
            }
        }

        /// A stand-in that knows `cookie`, and sends `replies` after the proof.
        async fn honest(cookie: Cookie, replies: Vec<String>) -> (SocketAddr, Received) {
            let answer = move |hello: Hello, address| {
                ToPlugin::Challenge(challenge(&cookie, &hello, address))
            };
            stand_in(answer, replies).await
        }

        fn json(message: &ToPlugin) -> String {
            serde_json::to_string(message).unwrap()
        }

        /// After the welcome come notifications and lag notices, in order, and
        /// then the end of the connection.
        #[tokio::test]
        async fn a_welcomed_plugin_receives_what_is_sent_until_the_end() {
            let (cookie_path, cookie) = cookie_file();
            let notification = Notification {
                kind: Kind::Tx,
                id: rand::random(),
            };
            let replies = vec![
                json(&ToPlugin::Welcome {}),
                json(&ToPlugin::Notification(notification)),
                json(&ToPlugin::Lagged(5)),
            ];
            let (address, received) = honest(cookie, replies).await;

            let mut connection = connect(address, &cookie_path, "test", vec![Kind::Tx])
                .await
                .unwrap();

            let received = received.await.unwrap();
            let FromPlugin::Hello(hello) = serde_json::from_str(&received[0]).unwrap() else {
                panic!("not a hello: {}", received[0]);
            };
            assert_eq!("test", hello.name);
            assert_eq!(PROTOCOL_VERSION, hello.protocol);
            assert_eq!(vec![Kind::Tx], hello.subscribe);
            assert_eq!(RPC, connection.rpc().to_string());
            assert_eq!(
                Some(Event::Notification(notification)),
                connection.next().await.unwrap()
            );
            assert_eq!(Some(Event::Lagged(5)), connection.next().await.unwrap());
            assert_eq!(None, connection.next().await.unwrap());
        }

        /// Neither the hello nor the proof contains the cookie.
        #[tokio::test]
        async fn the_cookie_is_never_sent() {
            let (cookie_path, cookie) = cookie_file();
            let (address, received) = honest(cookie, vec![json(&ToPlugin::Welcome {})]).await;
            connect(address, &cookie_path, "test", vec![])
                .await
                .unwrap();

            let received = received.await.unwrap();
            assert_eq!(2, received.len());
            for line in received {
                assert!(!line.to_lowercase().contains(&cookie_hex(&cookie)));
            }
        }

        /// A plugin sends no proof to what does not know the cookie, or gives
        /// another address of `neptune-core`'s JSON-RPC than it proved, or
        /// proved its knowledge for another port, as one that is forwarded to
        /// would, or for another plugin's nonce.
        #[tokio::test]
        async fn a_plugin_sends_no_proof_to_a_false_neptune_defi() {
            type Forge = fn(&Cookie, Hello, SocketAddr) -> Challenge;
            let forgeries: [(&str, Forge); 4] = [
                ("another cookie", |_, hello, address| {
                    challenge(&rand::random(), &hello, address)
                }),
                ("another rpc address", |cookie, hello, address| Challenge {
                    rpc: "127.0.0.1:9798".parse().unwrap(),
                    ..challenge(cookie, &hello, address)
                }),
                ("another port", |cookie, hello, address| {
                    let port = address.port() ^ 1;
                    challenge(cookie, &hello, SocketAddr::new(address.ip(), port))
                }),
                ("another nonce", |cookie, hello, address| {
                    let nonce = rand::random();
                    challenge(cookie, &Hello { nonce, ..hello }, address)
                }),
            ];
            for (what, forge) in forgeries {
                let (cookie_path, cookie) = cookie_file();
                let answer = move |hello: Hello, address| {
                    ToPlugin::Challenge(forge(&cookie, hello, address))
                };
                let (address, received) = stand_in(answer, vec![]).await;

                let result = connect(address, &cookie_path, "test", vec![]).await;

                assert!(
                    matches!(result, Err(ConnectError::WrongCookie(of)) if of == address),
                    "{what}: {result:?}"
                );
                assert_eq!(1, received.await.unwrap().len(), "{what}");
            }
        }

        #[tokio::test]
        async fn a_refusal_is_an_error_carrying_the_reason() {
            let refusal = || ToPlugin::Refused("a reason".to_owned());
            let (cookie_path, cookie) = cookie_file();
            for (address, _) in [
                stand_in(move |_, _| refusal(), vec![]).await,
                honest(cookie, vec![json(&refusal())]).await,
            ] {
                let result = connect(address, &cookie_path, "test", vec![]).await;
                assert!(
                    matches!(&result, Err(ConnectError::Refused(reason)) if reason == "a reason"),
                    "{result:?}"
                );
            }
        }

        /// Anything but a challenge first, anything but a welcome second, and
        /// anything but a notification or a lag notice after that, breaks the
        /// protocol.
        #[tokio::test]
        async fn a_message_out_of_place_is_a_protocol_error() {
            let (cookie_path, cookie) = cookie_file();
            let welcome = json(&ToPlugin::Welcome {});
            for (address, _) in [
                stand_in(|_, _| ToPlugin::Welcome {}, vec![]).await,
                honest(cookie, vec![]).await,
                honest(cookie, vec!["nonsense".to_owned()]).await,
                honest(cookie, vec![json(&ToPlugin::Lagged(1))]).await,
            ] {
                let result = connect(address, &cookie_path, "test", vec![]).await;
                assert!(
                    matches!(result, Err(ConnectError::Protocol(_))),
                    "{result:?}"
                );
            }

            for second in [welcome.clone(), "nonsense".to_owned()] {
                let (address, _) = honest(cookie, vec![welcome.clone(), second.clone()]).await;
                let mut connection = connect(address, &cookie_path, "test", vec![])
                    .await
                    .unwrap();
                assert!(
                    matches!(connection.next().await, Err(ConnectError::Protocol(_))),
                    "{second}"
                );
            }
        }

        /// So is a cookie file that holds no cookie: a short one is easy to
        /// guess.
        #[tokio::test]
        async fn a_missing_cookie_file_or_listener_is_an_io_error() {
            let (cookie_path, cookie) = cookie_file();
            let (address, _) = honest(cookie, vec![]).await;
            let missing = cookie_path.with_file_name("no-such-cookie");
            let result = connect(address, &missing, "test", vec![]).await;
            assert!(matches!(result, Err(ConnectError::Io(_))));

            let empty = cookie_path.with_file_name("empty");
            std::fs::write(&empty, []).unwrap();
            let result = connect(address, &empty, "test", vec![]).await;
            assert!(matches!(result, Err(ConnectError::Io(_))));

            let unused = std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap();
            let result = connect(unused, &cookie_path, "test", vec![]).await;
            assert!(matches!(result, Err(ConnectError::Io(_))));
        }
    }
}
