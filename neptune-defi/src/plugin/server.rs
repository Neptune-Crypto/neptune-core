//! The plugins connected to `neptune-defi`, one task per plugin.

use std::net::SocketAddr;
use std::time::Duration;

use crate::cookie::Cookie;
use crate::plugin::admit;
use crate::plugin::read_line;
use crate::plugin::send;
use crate::plugin::FromPlugin;
use crate::plugin::Hello;
use crate::plugin::Kind;
use crate::plugin::Notification;
use crate::plugin::ToPlugin;
use tokio::io::BufReader;
use tokio::net::tcp::OwnedReadHalf;
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::TcpListener;
use tokio::net::TcpStream;
use tokio::sync::broadcast;
use tokio::sync::mpsc;

use super::relay::Relay;
use super::relay::Seat;

/// How long an accept loop waits after `accept` fails before it tries again.
/// Some failures, such as running out of file descriptors, persist, and
/// retrying at once would spin.
pub const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);

/// How many notifications a plugin may fall behind by before the oldest are
/// dropped for it.
pub const BACKLOG: usize = 1024;

/// What every plugin is told, and what it must prove to know.
#[derive(Debug, Clone, Copy)]
pub struct Terms {
    /// The plugin cookie.
    pub cookie: Cookie,

    /// Where `neptune-core` serves JSON-RPC.
    pub rpc: SocketAddr,
}

/// Accept plugins on `listener` and serve each in a task of its own, with the
/// notifications sent on `notifications` and the requests of the others.
pub async fn serve(
    listener: TcpListener,
    terms: Terms,
    relay: Relay,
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
        tokio::spawn(serve_one(stream, terms, relay.clone(), receiver));
    }
}

/// Serve one plugin: shake hands, then send it every notification of a kind it
/// subscribed to, and pass requests and responses on between it and the others,
/// until it disconnects or breaks the protocol.
///
/// A plugin that [`admit`] refuses, or whose name another one has, is told why,
/// and the connection closes. A plugin that falls more than [`BACKLOG`]
/// notifications behind is sent [`ToPlugin::Lagged`] in place of the ones
/// dropped for it.
async fn serve_one(
    mut stream: TcpStream,
    terms: Terms,
    relay: Relay,
    notifications: broadcast::Receiver<Notification>,
) {
    let join = |hello: &Hello| relay.join(&hello.name);
    let admitted = admit(&mut stream, &terms.cookie, terms.rpc, join).await;
    let Ok((hello, (seat, requests))) = admitted else {
        return;
    };
    eprintln!("neptune-defi: plugin {:?} connected", hello.name);

    // Both run in this task, but neither waits for the other: a plugin that does
    // not read what it is sent is still read from.
    let (read, write) = stream.into_split();
    let reason = tokio::select! {
        reason = listen_to(read, &seat) => reason,
        reason = talk_to(write, &hello.subscribe, notifications, requests) => reason,
    };
    eprintln!("neptune-defi: plugin {:?} disconnected{reason}", hello.name);
}

/// Pass on the requests and responses of the plugin with the seat `seat`, which
/// arrive on `read`, until it disconnects or sends anything else. Returns what
/// to add to the report that it disconnected.
async fn listen_to(read: OwnedReadHalf, seat: &Seat) -> String {
    let mut read = BufReader::new(read);
    loop {
        let line = match read_line(&mut read).await {
            Ok(Some(line)) => line,
            Ok(None) => return String::new(),
            Err(error) => return format!(": {error}"),
        };
        match serde_json::from_str(&line) {
            Ok(FromPlugin::Request { id, to, body }) => seat.ask(id, &to, body),
            Ok(FromPlugin::Response(response)) => seat.answer(response),
            Ok(FromPlugin::Hello(_) | FromPlugin::Proof(_)) => {
                return ": it repeated its handshake".to_owned();
            }
            Err(error) => return format!(": it sent no message of the protocol: {error}"),
        }
    }
}

/// Send the plugin the notifications of the kinds `subscribed`, and what arrives
/// on `requests`, until it cannot be written to. Returns as [`listen_to`] does.
async fn talk_to(
    mut write: OwnedWriteHalf,
    subscribed: &[Kind],
    mut notifications: broadcast::Receiver<Notification>,
    mut requests: mpsc::UnboundedReceiver<ToPlugin>,
) -> String {
    loop {
        let message = tokio::select! {
            notification = notifications.recv() => match notification {
                Ok(notification) if subscribed.contains(&notification.kind) => {
                    ToPlugin::Notification(notification)
                }
                Ok(_) => continue,
                Err(broadcast::error::RecvError::Lagged(dropped)) => ToPlugin::Lagged(dropped),
                Err(broadcast::error::RecvError::Closed) => return String::new(),
            },
            Some(message) = requests.recv() => message,
        };
        if let Err(error) = send(&mut write, &message).await {
            return format!(": {error}");
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::cookie;
    use crate::plugin::connect;
    use crate::plugin::Answer;
    use crate::plugin::Challenge;
    use crate::plugin::ConnectError;
    use crate::plugin::Event;
    use crate::plugin::Nonce;
    use crate::plugin::Proof;
    use crate::plugin::Request;
    use crate::plugin::Response;
    use crate::plugin::PROTOCOL_VERSION;
    use crate::tasm_lib::prelude::Digest;
    use tokio::io::AsyncBufReadExt;
    use tokio::io::AsyncWriteExt;
    use tokio::io::Lines;

    use super::*;

    const COOKIE: Cookie = [0xc0; 32];
    const RPC: &str = "127.0.0.1:9797";

    struct Server {
        address: SocketAddr,
        notifications: broadcast::Sender<Notification>,
    }

    async fn server() -> Server {
        server_with(crate::plugin::relay::ANSWER_LIMIT).await
    }

    /// A server that waits `answer_limit` for the answer to a request.
    async fn server_with(answer_limit: Duration) -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (notifications, _) = broadcast::channel(4);
        let terms = Terms {
            cookie: COOKIE,
            rpc: RPC.parse().unwrap(),
        };
        tokio::spawn(serve(
            listener,
            terms,
            Relay::new(answer_limit),
            notifications.clone(),
        ));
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

    /// A hello under a name of its own.
    fn hello(nonce: Nonce, subscribe: Vec<Kind>) -> FromPlugin {
        hello_from(
            &format!("test-{:016x}", rand::random::<u64>()),
            nonce,
            subscribe,
        )
    }

    fn hello_from(name: &str, nonce: Nonce, subscribe: Vec<Kind>) -> FromPlugin {
        FromPlugin::Hello(Hello {
            name: name.to_owned(),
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
        let next_protocol = hello.replace(r#""protocol":3"#, r#""protocol":4"#);
        assert_ne!(hello, next_protocol);
        let proof = json(&FromPlugin::Proof([7; 32]));
        for (first, reason) in [
            (next_protocol.as_str(), "protocol 4 is not supported"),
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
            r#"{{"hello":{{"name":"{padding}","protocol":3,"nonce":"{nonce}","subscribe":[]}}}}"#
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

    impl Plugin {
        /// A welcomed plugin with the name `name`.
        async fn named(server: &Server, name: &str) -> Self {
            Self::try_named(server, name).await.unwrap()
        }

        /// A plugin with the name `name`, or why it is refused.
        async fn try_named(server: &Server, name: &str) -> Result<Self, String> {
            let mut plugin = Self::connect(server).await;
            let nonce = rand::random();
            plugin.send(&hello_from(name, nonce, vec![])).await;
            let Some(ToPlugin::Challenge(challenge)) = plugin.receive().await else {
                panic!("no challenge");
            };
            let proof = plugin_proof(&COOKIE, &nonce, &challenge, server.address);
            plugin.send(&FromPlugin::Proof(proof)).await;
            match plugin.receive().await {
                Some(ToPlugin::Welcome {}) => Ok(plugin),
                Some(ToPlugin::Refused(reason)) => Err(reason),
                other => panic!("got {other:?}"),
            }
        }

        async fn ask(&mut self, id: u64, to: &str, body: &str) {
            let (to, body) = (to.to_owned(), body.to_owned());
            self.send(&FromPlugin::Request { id, to, body }).await;
        }

        /// The next message, which is a request.
        async fn asked(&mut self) -> Request {
            match self.receive().await {
                Some(ToPlugin::Request(request)) => request,
                other => panic!("got {other:?}"),
            }
        }

        async fn answer(&mut self, id: u64, result: &str) {
            let answer = Answer::Result(result.to_owned());
            self.send(&FromPlugin::Response(Response { id, answer }))
                .await;
        }

        /// The next message, which is a response: its id, and its result or
        /// error.
        async fn answered(&mut self) -> (u64, Result<String, String>) {
            match self.receive().await {
                Some(ToPlugin::Response(Response { id, answer })) => match answer {
                    Answer::Result(result) => (id, Ok(result)),
                    Answer::Error(error) => (id, Err(error)),
                },
                other => panic!("got {other:?}"),
            }
        }

        /// Fails if the plugin was sent anything before a request that it now
        /// makes to an absent plugin is answered.
        async fn was_sent_nothing(&mut self) {
            self.ask(999, "absent", "").await;
            assert_eq!(999, self.answered().await.0);
        }
    }

    /// A request reaches the plugin it names, with the name of the asker, and
    /// no other plugin; the response reaches the asker, under the id that the
    /// asker chose, be it a result or an error.
    #[tokio::test]
    async fn a_request_reaches_only_the_plugin_it_names() {
        let server = server().await;
        let mut asker = Plugin::named(&server, "asker").await;
        let mut answerer = Plugin::named(&server, "answerer").await;
        let mut bystander = Plugin::named(&server, "bystander").await;

        asker.ask(7, "answerer", "a \"question\"\n").await;
        let request = answerer.asked().await;
        assert_eq!("asker", request.from);
        assert_eq!("a \"question\"\n", request.body);
        answerer.answer(request.id, "an answer").await;
        assert_eq!((7, Ok("an answer".to_owned())), asker.answered().await);

        asker.ask(8, "answerer", "another").await;
        let id = answerer.asked().await.id;
        let answer = Answer::Error("a reason".to_owned());
        let response = FromPlugin::Response(Response { id, answer });
        answerer.send(&response).await;
        assert_eq!((8, Err("a reason".to_owned())), asker.answered().await);

        bystander.was_sent_nothing().await;
    }

    /// Two askers use the same id and are answered in reverse order, and each
    /// gets its own answer.
    #[tokio::test]
    async fn two_askers_may_use_the_same_id() {
        let server = server().await;
        let mut first = Plugin::named(&server, "first").await;
        let mut second = Plugin::named(&server, "second").await;
        let mut answerer = Plugin::named(&server, "answerer").await;

        first.ask(7, "answerer", "").await;
        let of_first = answerer.asked().await;
        second.ask(7, "answerer", "").await;
        let of_second = answerer.asked().await;
        assert_ne!(of_first.id, of_second.id);

        answerer.answer(of_second.id, "to the second").await;
        answerer.answer(of_first.id, "to the first").await;
        assert_eq!((7, Ok("to the first".to_owned())), first.answered().await);
        assert_eq!((7, Ok("to the second".to_owned())), second.answered().await);
    }

    #[tokio::test]
    async fn a_request_to_an_absent_plugin_is_an_error() {
        let server = server().await;
        let mut asker = Plugin::named(&server, "asker").await;
        asker.ask(7, "absent", "").await;
        let (id, answer) = asker.answered().await;
        assert_eq!(7, id);
        assert!(answer.unwrap_err().contains("absent"));
    }

    /// The asker is told at once, not after the time for an answer.
    #[tokio::test]
    async fn a_plugin_that_disconnects_mid_request_yields_an_error() {
        let server = server().await;
        let mut asker = Plugin::named(&server, "asker").await;
        let mut answerer = Plugin::named(&server, "answerer").await;
        asker.ask(7, "answerer", "").await;
        answerer.asked().await;
        drop(answerer);

        let (id, answer) = asker.answered().await;
        assert_eq!(7, id);
        assert!(answer.unwrap_err().contains("disconnected"));
    }

    /// The asker of a plugin that does not answer is told so once the time is
    /// up, and an answer after that is not passed on.
    #[tokio::test]
    async fn a_silent_plugin_yields_an_error_when_its_time_is_up() {
        let server = server_with(Duration::from_millis(200)).await;
        let mut asker = Plugin::named(&server, "asker").await;
        let mut answerer = Plugin::named(&server, "answerer").await;
        asker.ask(7, "answerer", "").await;
        let request = answerer.asked().await;

        let (id, answer) = asker.answered().await;
        assert_eq!(7, id);
        assert!(answer.unwrap_err().contains("in time"));

        answerer.answer(request.id, "late").await;
        answerer.was_sent_nothing().await;
        asker.was_sent_nothing().await;
    }

    /// Only the plugin that was asked can answer, and only once.
    #[tokio::test]
    async fn a_response_from_another_plugin_is_ignored() {
        let server = server().await;
        let mut asker = Plugin::named(&server, "asker").await;
        let mut answerer = Plugin::named(&server, "answerer").await;
        let mut other = Plugin::named(&server, "other").await;
        asker.ask(7, "answerer", "").await;
        let request = answerer.asked().await;

        other.answer(request.id, "false").await;
        other.was_sent_nothing().await;
        answerer.answer(request.id, "true").await;
        answerer.answer(request.id, "again").await;
        answerer.was_sent_nothing().await;

        assert_eq!((7, Ok("true".to_owned())), asker.answered().await);
        asker.was_sent_nothing().await;
    }

    /// A plugin gets no more requests than it may have to answer at once, and
    /// more once it has answered one.
    #[tokio::test]
    async fn a_plugin_has_only_so_many_requests_to_answer() {
        let server = server().await;
        let mut asker = Plugin::named(&server, "asker").await;
        let mut answerer = Plugin::named(&server, "answerer").await;
        for id in 0..65 {
            asker.ask(id, "answerer", "").await;
        }
        let (id, answer) = asker.answered().await;
        assert_eq!(64, id);
        assert!(answer.unwrap_err().contains("too many"));

        let request = answerer.asked().await;
        answerer.answer(request.id, "").await;
        assert_eq!((0, Ok(String::new())), asker.answered().await);
        asker.ask(65, "answerer", "the next").await;
        for _ in 1..64 {
            answerer.asked().await;
        }
        assert_eq!("the next", answerer.asked().await.body);
    }

    /// The name of a plugin is refused to another one while it is connected,
    /// and only then.
    #[tokio::test]
    async fn a_name_in_use_is_refused_and_free_after_a_disconnect() {
        let server = server().await;
        let mut asker = Plugin::named(&server, "asker").await;
        let mut first = Plugin::named(&server, "answerer").await;
        let refusal = Plugin::try_named(&server, "answerer").await.err().unwrap();
        assert!(refusal.contains("answerer"), "{refusal}");

        // The refused one took nothing from the first.
        asker.ask(1, "answerer", "").await;
        first.asked().await;
        drop(first);
        assert!(asker.answered().await.1.is_err());

        let mut second = Plugin::named(&server, "answerer").await;
        asker.ask(2, "answerer", "").await;
        let request = second.asked().await;
        second.answer(request.id, "").await;
        assert_eq!((2, Ok(String::new())), asker.answered().await);
    }

    /// A plugin that sends what is no message, a message of the handshake, or
    /// one that is too long is disconnected, and no other plugin is.
    #[tokio::test]
    async fn a_plugin_that_breaks_the_protocol_is_disconnected() {
        let server = server().await;
        let mut other = Plugin::named(&server, "other").await;
        let proof = serde_json::to_string(&FromPlugin::Proof([7; 32])).unwrap();
        let too_long = "x".repeat(crate::plugin::MAX_MESSAGE_LENGTH as usize + 1);
        for line in ["nonsense", "", &proof, &too_long] {
            let mut plugin = Plugin::named(&server, "breaker").await;
            let _ = plugin.write.write_all(line.as_bytes()).await;
            let _ = plugin.write.write_all(b"\n").await;
            // The connection may be reset, as the rest of the line is not read.
            let end = tokio::time::timeout(Duration::from_secs(10), plugin.lines.next_line());
            assert!(!matches!(end.await.unwrap(), Ok(Some(_))));
        }
        other.was_sent_nothing().await;
    }

    /// What a plugin is notified of while it waits for an answer is kept for it,
    /// in order.
    #[tokio::test]
    async fn notifications_during_a_request_are_all_delivered_in_order() {
        let server = server().await;
        let mut answerer = Plugin::named(&server, "answerer").await;
        let path = std::env::temp_dir().join(format!("{:016x}", rand::random::<u64>()));
        std::fs::write(&path, COOKIE).unwrap();
        let mut asker = connect(server.address, &path, "asker", vec![Kind::Block])
            .await
            .unwrap();
        std::fs::remove_file(&path).unwrap();

        let requester = asker.requester();
        let asking =
            tokio::spawn(async move { requester.request("answerer", String::new()).await });
        let request = answerer.asked().await;
        let sent = [(); 3].map(|()| notification(Kind::Block));
        for notification in sent {
            server.notifications.send(notification).unwrap();
        }
        answerer.answer(request.id, "an answer").await;

        assert_eq!(Ok("an answer".to_owned()), asking.await.unwrap());
        for expected in sent {
            let event = asker.next().await.unwrap();
            assert_eq!(Some(Event::Notification(expected)), event);
        }
    }

    /// Two plugins that use the library ask each other before either answers,
    /// and both get their answers.
    #[tokio::test]
    async fn two_plugins_can_ask_each_other_at_once() {
        let server = server().await;
        let path = std::env::temp_dir().join(format!("{:016x}", rand::random::<u64>()));
        std::fs::write(&path, COOKIE).unwrap();
        let mut left = connect(server.address, &path, "left", vec![])
            .await
            .unwrap();
        let mut right = connect(server.address, &path, "right", vec![Kind::Block])
            .await
            .unwrap();
        std::fs::remove_file(&path).unwrap();

        let of_left = left.requester();
        let of_right = right.requester();
        let asking = tokio::spawn(async move {
            tokio::join!(
                of_left.request("right", "from left".to_owned()),
                of_right.request("left", "from right".to_owned()),
            )
        });
        for (plugin, body) in [(&mut left, "from right"), (&mut right, "from left")] {
            let Some(Event::Request(request)) = plugin.next().await.unwrap() else {
                panic!("not a request");
            };
            assert_eq!(body, request.body);
            let answer = Answer::Result(format!("re: {body}"));
            plugin.requester().respond(request.id, answer);
        }
        let (to_left, to_right) = asking.await.unwrap();
        assert_eq!(Ok("re: from left".to_owned()), to_left);
        assert_eq!(Ok("re: from right".to_owned()), to_right);
    }
}
