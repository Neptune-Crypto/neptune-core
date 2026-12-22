//! The plugins connected to `neptune-defi`, one task per plugin.

use std::net::SocketAddr;

use neptune_defi::cookie::Cookie;
use neptune_defi::plugin::admit;
use neptune_defi::plugin::send;
use neptune_defi::plugin::Notification;
use neptune_defi::plugin::ToPlugin;
use tokio::net::TcpListener;
use tokio::net::TcpStream;
use tokio::sync::broadcast;

use crate::notify::ACCEPT_RETRY_DELAY;

/// How many notifications a plugin may fall behind by before the oldest are
/// dropped for it.
pub(crate) const BACKLOG: usize = 1024;

/// What every plugin is told, and what it must prove to know.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Terms {
    /// The plugin cookie.
    pub(crate) cookie: Cookie,

    /// Where `neptune-core` serves JSON-RPC.
    pub(crate) rpc: SocketAddr,
}

/// Accept plugins on `listener` and serve each in a task of its own, with the
/// notifications sent on `notifications`.
pub(crate) async fn serve(
    listener: TcpListener,
    terms: Terms,
    notifications: broadcast::Sender<Notification>,
) {
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(error) => {
                eprintln!("Could not accept a plugin: {error}");
                tokio::time::sleep(ACCEPT_RETRY_DELAY).await;
                continue;
            }
        };

        // Subscribing before the handshake keeps the notifications sent
        // during it, so a welcomed plugin misses none sent after it connected.
        let receiver = notifications.subscribe();
        tokio::spawn(serve_one(stream, terms, receiver));
    }
}

/// Serve one plugin: shake hands, then send it every notification of a kind it
/// subscribed to, until it disconnects.
///
/// A plugin that [`admit`] refuses is told why, and the connection closes. A
/// plugin that falls more than [`BACKLOG`] notifications behind is sent
/// [`ToPlugin::Lagged`] in place of the ones dropped for it.
//
// ponytail: a plugin that disconnects is noticed only when the next
// notification for it cannot be written. Read from the plugin too once it has
// anything to say after its hello.
async fn serve_one(
    mut stream: TcpStream,
    terms: Terms,
    mut notifications: broadcast::Receiver<Notification>,
) {
    let Ok(hello) = admit(&mut stream, &terms.cookie, terms.rpc).await else {
        return;
    };
    eprintln!("neptune-defi: plugin {:?} connected", hello.name);

    loop {
        let message = match notifications.recv().await {
            Ok(notification) if hello.subscribe.contains(&notification.kind) => {
                ToPlugin::Notification(notification)
            }
            Ok(_) => continue,
            Err(broadcast::error::RecvError::Lagged(dropped)) => ToPlugin::Lagged(dropped),
            Err(broadcast::error::RecvError::Closed) => return,
        };
        if send(&mut stream, &message).await.is_err() {
            eprintln!("neptune-defi: plugin {:?} disconnected", hello.name);
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use neptune_defi::cookie;
    use neptune_defi::plugin::connect;
    use neptune_defi::plugin::Challenge;
    use neptune_defi::plugin::ConnectError;
    use neptune_defi::plugin::FromPlugin;
    use neptune_defi::plugin::Hello;
    use neptune_defi::plugin::Kind;
    use neptune_defi::plugin::Nonce;
    use neptune_defi::plugin::Proof;
    use neptune_defi::plugin::PROTOCOL_VERSION;
    use neptune_defi::tasm_lib::prelude::Digest;
    use tokio::io::AsyncBufReadExt;
    use tokio::io::AsyncWriteExt;
    use tokio::io::BufReader;
    use tokio::io::Lines;
    use tokio::net::tcp::OwnedReadHalf;
    use tokio::net::tcp::OwnedWriteHalf;

    use super::*;

    const COOKIE: Cookie = [0xc0; 32];
    const RPC: &str = "127.0.0.1:9797";

    struct Server {
        address: SocketAddr,
        notifications: broadcast::Sender<Notification>,
    }

    async fn server() -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (notifications, _) = broadcast::channel(4);
        let terms = Terms {
            cookie: COOKIE,
            rpc: RPC.parse().unwrap(),
        };
        tokio::spawn(serve(listener, terms, notifications.clone()));
        Server {
            address,
            notifications,
        }
    }

    /// The two proofs, computed from the documentation of the protocol rather
    /// than with the code under test.
    fn proof(cookie: &Cookie, lines: &[&str]) -> Proof {
        use hmac::Mac;
        <hmac::Hmac<sha2::Sha256> as Mac>::new_from_slice(cookie)
            .unwrap()
            .chain_update(lines.join("\n"))
            .finalize()
            .into_bytes()
            .into()
    }

    fn plugin_proof(
        cookie: &Cookie,
        plugin_nonce: &Nonce,
        challenge: &Challenge,
        address: SocketAddr,
    ) -> Proof {
        let nonces = [plugin_nonce, &challenge.nonce].map(hex::encode);
        let address = address.to_string();
        proof(
            cookie,
            &["neptune-plugin", &nonces[0], &nonces[1], &address],
        )
    }

    struct Plugin {
        lines: Lines<BufReader<OwnedReadHalf>>,
        write: OwnedWriteHalf,
    }

    impl Plugin {
        async fn connect(server: &Server) -> Self {
            let (read, write) = TcpStream::connect(server.address)
                .await
                .unwrap()
                .into_split();
            Self {
                lines: BufReader::new(read).lines(),
                write,
            }
        }

        async fn send(&mut self, message: &FromPlugin) {
            send(&mut self.write, message).await.unwrap();
        }

        /// The next message, or `None` once the connection is closed.
        async fn receive(&mut self) -> Option<ToPlugin> {
            let line = tokio::time::timeout(Duration::from_secs(10), self.lines.next_line())
                .await
                .unwrap()
                .unwrap()?;
            Some(serde_json::from_str(&line).unwrap())
        }

        /// The reason why the plugin is refused, after which the connection
        /// closes.
        async fn refused(&mut self) -> String {
            let reason = match self.receive().await {
                Some(ToPlugin::Refused(reason)) => reason,
                other => panic!("got {other:?}"),
            };
            assert_eq!(None, self.receive().await);
            reason
        }

        /// Say hello with `nonce`, and take the challenge.
        async fn hello(&mut self, nonce: Nonce, subscribe: Vec<Kind>) -> Challenge {
            self.send(&hello(nonce, subscribe)).await;
            match self.receive().await {
                Some(ToPlugin::Challenge(challenge)) => challenge,
                other => panic!("got {other:?}"),
            }
        }

        /// Say hello, and answer the challenge with the right proof.
        async fn shake_hands(&mut self, server: &Server, subscribe: Vec<Kind>) {
            let nonce = rand::random();
            let challenge = self.hello(nonce, subscribe).await;
            let proof = plugin_proof(&COOKIE, &nonce, &challenge, server.address);
            self.send(&FromPlugin::Proof(proof)).await;
            assert_eq!(Some(ToPlugin::Welcome {}), self.receive().await);
        }

        async fn welcomed(server: &Server, subscribe: Vec<Kind>) -> Self {
            let mut plugin = Self::connect(server).await;
            plugin.shake_hands(server, subscribe).await;
            plugin
        }
    }

    fn hello(nonce: Nonce, subscribe: Vec<Kind>) -> FromPlugin {
        FromPlugin::Hello(Hello {
            name: "test".to_owned(),
            protocol: PROTOCOL_VERSION,
            nonce,
            subscribe,
        })
    }

    fn notification(kind: Kind) -> Notification {
        Notification {
            kind,
            id: rand::random::<Digest>(),
        }
    }

    /// The challenge gives where `neptune-core` serves JSON-RPC, and proves
    /// that `neptune-defi` knows the cookie; a plugin that proves the same is
    /// welcomed.
    #[tokio::test]
    async fn a_plugin_with_the_cookie_is_welcomed() {
        let server = server().await;
        let mut plugin = Plugin::connect(&server).await;
        let nonce = rand::random();
        let challenge = plugin.hello(nonce, vec![]).await;

        assert_eq!(PROTOCOL_VERSION, challenge.protocol);
        assert_eq!(RPC, challenge.rpc.to_string());
        let nonces = [nonce, challenge.nonce].map(hex::encode);
        let address = server.address.to_string();
        let lines = ["neptune-defi", &nonces[0], &nonces[1], &address, RPC];
        assert_eq!(proof(&COOKIE, &lines), challenge.proof);

        let proof = plugin_proof(&COOKIE, &nonce, &challenge, server.address);
        plugin.send(&FromPlugin::Proof(proof)).await;
        assert_eq!(Some(ToPlugin::Welcome {}), plugin.receive().await);
    }

    /// The proof under another cookie, the proof for another port, which is
    /// what a plugin gives to a process that forwards its messages, and
    /// `neptune-defi`'s own proof are refused.
    #[tokio::test]
    async fn a_plugin_with_a_wrong_proof_is_refused() {
        type Forge = fn(&Nonce, &Challenge, SocketAddr) -> Proof;
        let forgeries: [(&str, Forge); 3] = [
            ("another cookie", |nonce, challenge, address| {
                plugin_proof(&rand::random(), nonce, challenge, address)
            }),
            ("another port", |nonce, challenge, address| {
                let address = SocketAddr::new(address.ip(), address.port() ^ 1);
                plugin_proof(&COOKIE, nonce, challenge, address)
            }),
            ("neptune-defi's own", |_, challenge, _| challenge.proof),
        ];
        let server = server().await;
        for (what, forge) in forgeries {
            let mut plugin = Plugin::connect(&server).await;
            let nonce = rand::random();
            let challenge = plugin.hello(nonce, vec![]).await;
            let proof = forge(&nonce, &challenge, server.address);
            plugin.send(&FromPlugin::Proof(proof)).await;
            assert_eq!("wrong cookie", plugin.refused().await, "{what}");
        }
    }

    /// A proof that was accepted once is refused on another connection, also
    /// with the same nonce of the plugin's.
    #[tokio::test]
    async fn a_proof_from_an_earlier_connection_is_refused() {
        let server = server().await;
        let nonce = rand::random();
        let mut first = Plugin::connect(&server).await;
        let challenge = first.hello(nonce, vec![]).await;
        let proof = plugin_proof(&COOKIE, &nonce, &challenge, server.address);
        first.send(&FromPlugin::Proof(proof)).await;
        assert_eq!(Some(ToPlugin::Welcome {}), first.receive().await);

        let mut second = Plugin::connect(&server).await;
        second.hello(nonce, vec![]).await;
        second.send(&FromPlugin::Proof(proof)).await;
        assert_eq!("wrong cookie", second.refused().await);
    }

    /// A plugin that reaches `neptune-defi` through a process that listens on
    /// another port and forwards every byte does not connect, although both
    /// ends know the cookie. Directly, it does.
    #[tokio::test]
    async fn a_forwarded_handshake_fails() {
        let server = server().await;
        let forwarder = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let forwarded = forwarder.local_addr().unwrap();
        let target = server.address;
        tokio::spawn(async move {
            let (mut plugin, _) = forwarder.accept().await.unwrap();
            let mut defi = TcpStream::connect(target).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut plugin, &mut defi).await;
        });

        let directory = std::env::temp_dir()
            .join("neptune-defi-forward-tests")
            .join(format!("{:016x}", rand::random::<u64>()));
        let path = directory.join("cookie");
        cookie::write(&path).unwrap();
        std::fs::write(&path, COOKIE).unwrap();

        let result = connect(forwarded, &path, "test", vec![]).await;
        assert!(
            matches!(result, Err(ConnectError::WrongCookie(address)) if address == forwarded),
            "{result:?}"
        );
        let direct = connect(server.address, &path, "test", vec![]).await;
        assert_eq!(RPC, direct.unwrap().rpc().to_string());
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// A plugin that breaks the protocol is refused, and told why.
    #[tokio::test]
    async fn a_plugin_is_refused_without_a_hello_the_protocol_or_a_proof() {
        let server = server().await;
        let json = |message: &FromPlugin| serde_json::to_string(message).unwrap();
        let hello = json(&hello([7; 32], vec![Kind::Block]));
        let next_protocol = hello.replace(r#""protocol":2"#, r#""protocol":3"#);
        assert_ne!(hello, next_protocol);
        let proof = json(&FromPlugin::Proof([7; 32]));
        for (first, reason) in [
            (next_protocol.as_str(), "protocol 3 is not supported"),
            ("hello", "not a hello"),
            (r#"{"welcome":{}}"#, "not a hello"),
            ("", "not a hello"),
            (&proof, "not a hello"),
        ] {
            let mut plugin = Plugin::connect(&server).await;
            let line = format!("{first}\n");
            plugin.write.write_all(line.as_bytes()).await.unwrap();
            let refusal = plugin.refused().await;
            assert!(refusal.starts_with(reason), "{first:?}: {refusal}");
        }
        for second in ["proof", "", &hello] {
            let mut plugin = Plugin::connect(&server).await;
            plugin.hello([7; 32], vec![]).await;
            let line = format!("{second}\n");
            plugin.write.write_all(line.as_bytes()).await.unwrap();
            let refusal = plugin.refused().await;
            assert!(refusal.starts_with("not a proof"), "{second:?}: {refusal}");
        }
    }

    /// Each plugin is sent the kinds it subscribed to, in the order they were
    /// sent, and no other.
    #[tokio::test]
    async fn each_plugin_is_sent_the_kinds_it_subscribed_to() {
        let server = server().await;
        let mut blocks = Plugin::welcomed(&server, vec![Kind::Block]).await;
        let mut both = Plugin::welcomed(&server, vec![Kind::Tx, Kind::Proposal]).await;

        let sent = [
            notification(Kind::Block),
            notification(Kind::Tx),
            notification(Kind::Proposal),
            notification(Kind::Block),
        ];
        for notification in sent {
            server.notifications.send(notification).unwrap();
        }

        for expected in [sent[0], sent[3]] {
            assert_eq!(
                Some(ToPlugin::Notification(expected)),
                blocks.receive().await
            );
        }
        for expected in [sent[1], sent[2]] {
            assert_eq!(Some(ToPlugin::Notification(expected)), both.receive().await);
        }
    }

    /// A plugin that falls behind is told how many notifications it missed,
    /// and then gets the ones still kept.
    #[tokio::test]
    async fn a_plugin_that_falls_behind_is_told_how_far() {
        let server = server().await;

        // Connect, but do not finish the handshake, so the plugin's task does
        // not consume notifications yet. The test channel keeps 4.
        let mut plugin = Plugin::connect(&server).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        let sent = (0..6)
            .map(|_| notification(Kind::Block))
            .collect::<Vec<_>>();
        for notification in &sent {
            server.notifications.send(*notification).unwrap();
        }
        plugin.shake_hands(&server, vec![Kind::Block]).await;

        assert_eq!(Some(ToPlugin::Lagged(2)), plugin.receive().await);
        for expected in &sent[2..] {
            assert_eq!(
                Some(ToPlugin::Notification(*expected)),
                plugin.receive().await
            );
        }
    }

    /// A plugin that says nothing, or nothing after its hello, is refused once
    /// the time for the handshake is up, rather than holding its task forever.
    #[tokio::test]
    async fn a_silent_plugin_is_refused_when_its_time_is_up() {
        let server = server().await;
        let mut silent = Plugin::connect(&server).await;
        let mut stopped = Plugin::connect(&server).await;
        stopped.hello(rand::random(), vec![]).await;
        for plugin in [&mut silent, &mut stopped] {
            let reason = plugin.refused().await;
            assert!(reason.starts_with("no handshake"), "{reason}");
        }
    }

    /// A hello longer than neptune-defi reads is refused, and only the limit
    /// is read.
    #[tokio::test]
    async fn an_oversized_hello_is_refused() {
        let server = server().await;
        let mut plugin = Plugin::connect(&server).await;
        let padding = "x".repeat(128 * 1024);
        let nonce = "00".repeat(32);
        let hello = format!(
            r#"{{"hello":{{"name":"{padding}","protocol":2,"nonce":"{nonce}","subscribe":[]}}}}"#
        );
        let _ = plugin
            .write
            .write_all(format!("{hello}\n").as_bytes())
            .await;
        match plugin.receive().await {
            Some(ToPlugin::Refused(reason)) => {
                assert!(reason.starts_with("not a hello"), "{reason}")
            }
            other => panic!("got {other:?}"),
        }
    }

    /// One plugin leaving does not disturb another.
    #[tokio::test]
    async fn a_plugin_that_leaves_does_not_disturb_the_others() {
        let server = server().await;
        let leaving = Plugin::welcomed(&server, vec![Kind::Block]).await;
        let mut staying = Plugin::welcomed(&server, vec![Kind::Block]).await;
        drop(leaving);

        let sent = (0..3)
            .map(|_| notification(Kind::Block))
            .collect::<Vec<_>>();
        for notification in &sent {
            server.notifications.send(*notification).unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        for expected in &sent {
            assert_eq!(
                Some(ToPlugin::Notification(*expected)),
                staying.receive().await
            );
        }
    }
}
