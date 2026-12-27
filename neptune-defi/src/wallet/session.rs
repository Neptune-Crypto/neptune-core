//! The sessions between a dapp and `neptune-defi-wallet`, over the requests that
//! `neptune-defi` passes on between plugins.
//!
//! Any plugin can take any name, so the name of a plugin proves nothing. What
//! proves who sent a message is the token of the dapp's connection, which the
//! dapp and `neptune-defi-wallet` both read from the file that
//! `neptune-defi-wallet` wrote when the user connected the dapp. The token itself
//! is never sent.
//!
//! Whoever opens a session asks in it, and the other answers. A dapp opens one to
//! call the methods `dapp_*`. `neptune-defi-wallet` opens one to call the dapp's
//! methods, with the plugin that has the dapp's name.
//!
//! ```text
//! asker                                        answerer
//!   |-- open: dapp, account, nonce S --------------->|
//!   |<- nonce W, proof ------------------------------|
//!   |-- message: W, number n, body, proof ---------->|
//!   |<- message: W, number n, body, proof -----------|
//! ```
//!
//! A proof is the HMAC-SHA256, under the token, of these lines, with the nonces
//! in hex:
//!
//! - of the answer to `open`: a text, S, W, the dapp's name, the account;
//! - of any other message: a text, S, W, n, the body.
//!
//! The text says who wrote the message, and in answer to what:
//!
//! | | a dapp asks | `neptune-defi-wallet` asks |
//! |---|---|---|
//! | answer to `open` | `neptune-defi-wallet opens` | `dapp opens` |
//! | the asker's message | `dapp` | `neptune-defi-wallet asks` |
//! | the answer | `neptune-defi-wallet` | `dapp answers` |
//!
//! The asker's numbers rise, so a message is accepted once. An answer has the
//! number of the message it answers. The body from the asker is a method and its
//! parameters, and the body to it is a result or an error.
//!
//! The proofs show who wrote a message and that nobody changed it. They hide
//! nothing.

use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::sync::Arc;
use std::sync::Mutex;

use hmac::Hmac;
use hmac::Mac;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde::Serialize;
use serde_json::Value;
use sha2::Sha256;

use super::daemon::Failure;
use crate::cookie::Cookie;
use crate::plugin::bytes_hex;
use crate::plugin::cookie_hex;
use crate::plugin::Answer;
use crate::plugin::Nonce;
use crate::plugin::Proof;
use crate::plugin::Request;
use crate::plugin::Requester;

/// The name under which `neptune-defi-wallet` connects to `neptune-defi`.
pub const WALLET: &str = "wallet";

/// How many sessions an answerer keeps. The oldest makes room for a new
/// one, and an asker opens another when it needs one.
// ponytail: a plugin that opens many sessions ends those of the others. Limit the
// sessions of each connection if a dapp ever has reason to do that.
const MAX_SESSIONS: usize = 1024;

/// Who opened a session, and so asks in it.
#[derive(Debug, Clone, Copy)]
pub enum Asker {
    Dapp,
    Wallet,
}

/// Who wrote a message.
#[derive(Debug, Clone, Copy)]
enum Author {
    Asker,
    Answerer,
}

/// What the proofs of one session are computed from.
#[derive(Clone)]
struct Secrets {
    token: Cookie,
    asker: Asker,
    asker_nonce: Nonce,
    answerer_nonce: Nonce,
}

impl fmt::Debug for Secrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secrets")
    }
}

impl Secrets {
    /// The MAC of `role`, the nonces and `rest`. Only the last line, a message's
    /// body, can contain a newline, so different inputs give different texts.
    fn mac(&self, role: &str, rest: &str) -> Hmac<Sha256> {
        let text = format!(
            "{role}\n{}\n{}\n{rest}",
            cookie_hex(&self.asker_nonce),
            cookie_hex(&self.answerer_nonce),
        );
        <Hmac<Sha256> as Mac>::new_from_slice(&self.token)
            .expect("HMAC takes a key of any length")
            .chain_update(text)
    }

    fn of_opening(&self, dapp: &str, account: u32) -> Hmac<Sha256> {
        let role = match self.asker {
            Asker::Dapp => "neptune-defi-wallet opens",
            Asker::Wallet => "dapp opens",
        };
        self.mac(role, &format!("{dapp}\n{account}"))
    }

    fn of_message(&self, author: Author, number: u64, body: &str) -> Hmac<Sha256> {
        let role = match (self.asker, author) {
            (Asker::Dapp, Author::Asker) => "dapp",
            (Asker::Dapp, Author::Answerer) => "neptune-defi-wallet",
            (Asker::Wallet, Author::Asker) => "neptune-defi-wallet asks",
            (Asker::Wallet, Author::Answerer) => "dapp answers",
        };
        self.mac(role, &format!("{number}\n{body}"))
    }

    fn seal(&self, author: Author, number: u64, body: String) -> Message {
        let proof = self.of_message(author, number, &body);
        Message {
            session: self.answerer_nonce,
            number,
            proof: proof.finalize().into_bytes().into(),
            body,
        }
    }

    fn is_by(&self, author: Author, message: &Message) -> bool {
        self.of_message(author, message.number, &message.body)
            .verify_slice(&message.proof)
            .is_ok()
    }
}

/// The body of an asker's request.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ToAnswerer {
    Open(Open),
    Message(Message),
}

/// Opens a session for the connection of `dapp` to `account`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Open {
    dapp: String,
    account: u32,
    #[serde(with = "bytes_hex")]
    nonce: Nonce,
}

/// The answer to [`Open`].
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Opened {
    #[serde(with = "bytes_hex")]
    nonce: Nonce,
    #[serde(with = "bytes_hex")]
    proof: Proof,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Message {
    /// The session, by the answerer's nonce.
    #[serde(with = "bytes_hex")]
    session: Nonce,
    number: u64,
    body: String,
    #[serde(with = "bytes_hex")]
    proof: Proof,
}

/// The body of a message from the asker.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Call {
    method: String,
    #[serde(default)]
    params: Value,
}

/// The body of a message to the asker.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Outcome {
    Result(Value),
    Error(Failure),
}

/// The sessions that an answerer keeps, the oldest first.
#[derive(Debug, Default)]
pub struct Sessions(VecDeque<Session>);

#[derive(Debug)]
struct Session {
    secrets: Secrets,
    account: u32,

    /// The number of the last message accepted.
    last_number: u64,
}

/// A message that the asker wrote in its session.
#[derive(Debug)]
struct Received {
    secrets: Secrets,
    account: u32,
    number: u64,
    body: String,
}

impl Received {
    /// The answer to this message.
    fn answer(&self, body: String) -> Message {
        self.secrets.seal(Author::Answerer, self.number, body)
    }
}

impl Sessions {
    /// Open the session that `request` of `asker` asks for, whose connection has
    /// the token `token`.
    fn open(&mut self, asker: Asker, request: &Open, token: Cookie) -> Opened {
        let secrets = Secrets {
            token,
            asker,
            asker_nonce: request.nonce,
            answerer_nonce: rand::random(),
        };
        let proof = secrets.of_opening(&request.dapp, request.account);
        let opened = Opened {
            nonce: secrets.answerer_nonce,
            proof: proof.finalize().into_bytes().into(),
        };
        if self.0.len() == MAX_SESSIONS {
            self.0.pop_front();
        }
        self.0.push_back(Session {
            secrets,
            account: request.account,
            last_number: 0,
        });
        opened
    }

    /// Accept `message` if the asker of its session wrote it and it was not
    /// accepted before.
    fn receive(&mut self, message: Message) -> Result<Received, String> {
        let session = self
            .0
            .iter_mut()
            .find(|session| session.secrets.answerer_nonce == message.session)
            .ok_or("there is no such session")?;
        if !session.secrets.is_by(Author::Asker, &message) {
            return Err("the message does not prove that the asker wrote it".to_owned());
        }
        if message.number <= session.last_number {
            return Err("the message is not newer than the last one".to_owned());
        }
        session.last_number = message.number;
        Ok(Received {
            secrets: session.secrets.clone(),
            account: session.account,
            number: message.number,
            body: message.body,
        })
    }
}

/// A program that answers calls in sessions: `neptune-defi-wallet`, or a dapp that
/// `neptune-defi-wallet` can call. [`answer`] does the rest.
pub trait Answerer: Send + Sync + 'static {
    /// Who opens the sessions.
    const ASKER: Asker;

    fn sessions(&self) -> &Mutex<Sessions>;

    /// The token of the connection of `dapp` to `account`, or why there is none.
    fn token(
        &self,
        dapp: &str,
        account: u32,
    ) -> impl Future<Output = Result<Cookie, String>> + Send;

    /// The result of `method` with the parameters `params`, for the connection to
    /// `account` with the token `token`.
    fn call(
        &self,
        token: &Cookie,
        account: u32,
        method: &str,
        params: Value,
    ) -> impl Future<Output = Result<Value, Failure>> + Send;
}

/// Have `answerer` answer another plugin's `request`, which opens a session or is a
/// message in one, without waiting for the answer to be ready.
///
/// The requests are to be passed on in the order in which they arrive, since the
/// numbers in a session must rise. What they ask runs side by side.
pub fn answer<A: Answerer>(answerer: &Arc<A>, request: Request, requester: Requester) {
    let answerer = answerer.clone();
    let received = match serde_json::from_str(&request.body) {
        Ok(ToAnswerer::Open(open)) => {
            tokio::spawn(async move {
                let token = answerer.token(&open.dapp, open.account).await;
                let answer = token.map_or_else(Answer::Error, |token| {
                    let mut sessions = answerer.sessions().lock().unwrap();
                    Answer::Result(json(&sessions.open(A::ASKER, &open, token)))
                });
                requester.respond(request.id, answer);
            });
            return;
        }
        Ok(ToAnswerer::Message(message)) => answerer.sessions().lock().unwrap().receive(message),
        Err(error) => Err(error.to_string()),
    };
    let received = match received {
        Ok(received) => received,
        Err(error) => return requester.respond(request.id, Answer::Error(error)),
    };
    tokio::spawn(async move {
        let result = match serde_json::from_str(&received.body) {
            Ok(Call { method, params }) => {
                let token = &received.secrets.token;
                answerer
                    .call(token, received.account, &method, params)
                    .await
            }
            Err(error) => Err(Failure::new(Failure::PARSE_ERROR, error)),
        };
        let outcome = result.map_or_else(Outcome::Error, Outcome::Result);
        let answer = received.answer(json(&outcome));
        requester.respond(request.id, Answer::Result(json(&answer)));
    });
}

/// Why a call gave no result, of a dapp or of a user's client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallError {
    /// `neptune-defi-wallet` refused the call.
    Refused(Failure),

    /// There is no answer that is known to be from `neptune-defi-wallet`, so the
    /// call may or may not have been carried out.
    Unanswered(String),
}

impl fmt::Display for CallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // A dapp's refusal may be one of neptune-defi-wallet's that the dapp
            // passes on, which says so already.
            Self::Refused(failure) => {
                const REFUSES: &str = "neptune-defi-wallet refuses: ";
                let failure = failure.to_string();
                let failure = failure.strip_prefix(REFUSES).unwrap_or(&failure);
                write!(f, "{REFUSES}{failure}")
            }
            Self::Unanswered(reason) => {
                write!(f, "no answer from neptune-defi-wallet: {reason}")
            }
        }
    }
}

impl std::error::Error for CallError {}

/// The asker's end of a session. It lasts until either program stops, or the user
/// disconnects the dapp.
#[derive(Debug)]
pub struct DappSession {
    requester: Requester,

    /// The name of the answerer as a plugin.
    answerer: String,
    secrets: Secrets,

    /// The number of the last message sent.
    last_number: Mutex<u64>,
}

impl DappSession {
    /// Open a session with the plugin `wallet`, which is [`WALLET`] but in tests,
    /// for the connection of `dapp` to `account`, whose token is `token`.
    pub async fn open(
        requester: Requester,
        wallet: &str,
        token: Cookie,
        dapp: &str,
        account: u32,
    ) -> Result<Self, CallError> {
        Self::open_as(Asker::Dapp, requester, wallet, token, dapp, account).await
    }

    /// Open a session of `neptune-defi-wallet`'s with the dapp `dapp`, which is the
    /// plugin of that name, for its connection to `account`.
    pub(super) async fn open_with_dapp(
        requester: Requester,
        token: Cookie,
        dapp: &str,
        account: u32,
    ) -> Result<Self, CallError> {
        Self::open_as(Asker::Wallet, requester, dapp, token, dapp, account).await
    }

    async fn open_as(
        asker: Asker,
        requester: Requester,
        answerer: &str,
        token: Cookie,
        dapp: &str,
        account: u32,
    ) -> Result<Self, CallError> {
        let asker_nonce = rand::random();
        let request = json(&ToAnswerer::Open(Open {
            dapp: dapp.to_owned(),
            account,
            nonce: asker_nonce,
        }));
        let answer = requester.request(answerer, request).await;
        let Opened { nonce, proof } = read(&answer.map_err(CallError::Unanswered)?)?;
        let secrets = Secrets {
            token,
            asker,
            asker_nonce,
            answerer_nonce: nonce,
        };
        if secrets
            .of_opening(dapp, account)
            .verify_slice(&proof)
            .is_err()
        {
            return Err(not_from_answerer());
        }
        Ok(Self {
            requester,
            answerer: answerer.to_owned(),
            secrets,
            last_number: Mutex::new(0),
        })
    }

    /// The result of `method` with the parameters `params`.
    pub async fn call<R: DeserializeOwned>(
        &self,
        method: &str,
        params: impl Serialize,
    ) -> Result<R, CallError> {
        let body = json(&Call {
            method: method.to_owned(),
            params: serde_json::to_value(params).expect("parameters are JSON"),
        });
        // The lock is held until the message is on its way, so that calls made at
        // once arrive in the order of their numbers.
        let (number, answer) = {
            let mut last_number = self.last_number.lock().unwrap();
            *last_number += 1;
            let message = self.secrets.seal(Author::Asker, *last_number, body);
            let request = json(&ToAnswerer::Message(message));
            (
                *last_number,
                self.requester.request(&self.answerer, request),
            )
        };

        let answer: Message = read(&answer.await.map_err(CallError::Unanswered)?)?;
        if answer.number != number || !self.secrets.is_by(Author::Answerer, &answer) {
            return Err(not_from_answerer());
        }
        match read(&answer.body)? {
            Outcome::Result(result) => serde_json::from_value(result).map_err(malformed),
            Outcome::Error(failure) => Err(CallError::Refused(failure)),
        }
    }
}

fn json(value: &impl Serialize) -> String {
    serde_json::to_string(value).expect("messages are JSON")
}

fn read<R: DeserializeOwned>(json: &str) -> Result<R, CallError> {
    serde_json::from_str(json).map_err(malformed)
}

fn malformed(error: serde_json::Error) -> CallError {
    CallError::Unanswered(format!("the answer is malformed: {error}"))
}

fn not_from_answerer() -> CallError {
    CallError::Unanswered("the answer does not prove that it is from there".to_owned())
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use serde_json::json;
    use tokio::net::TcpListener;
    use tokio::sync::broadcast;

    use super::*;
    use crate::plugin;
    use crate::plugin::relay::Relay;
    use crate::plugin::relay::ANSWER_LIMIT;
    use crate::plugin::server;
    use crate::plugin::Connection;
    use crate::plugin::Event;

    const TOKEN: Cookie = [0xaa; 32];

    /// The proofs equal values that Python's `hmac` gives.
    #[test]
    fn the_proofs_equal_fixed_vectors() {
        let secrets = |asker| Secrets {
            token: TOKEN,
            asker,
            asker_nonce: [0xbb; 32],
            answerer_nonce: [0xcc; 32],
        };
        let hex = |mac: Hmac<Sha256>| cookie_hex(&mac.finalize().into_bytes());
        let body = "a\nbody";
        for (asker, opening, message, answer) in [
            (
                Asker::Dapp,
                "86949fa756dc766953823a1f7997215aa90862c7a3e4fb01694c1ff0075bc108",
                "c91aee0d7f2eabb79253650f8697fe60e23f6253836e1539de03a074d33578f2",
                "1de2a43269cec98f81517a4f017c135c904d2835d4e3b1be04c31a767bf48df8",
            ),
            (
                Asker::Wallet,
                "1100c1fb70b9b60cbd40c24c88747296c550a75d093d850b074e2f278e2c4149",
                "54880f9ffb77b1ab665b5799cb0c0f3bfb0d7d6ff980ae8d60c57d85f99f5e22",
                "42d2116c2bb387382a44ee9e5d1298245de359b5c539fb7da98bea8c08e9a67c",
            ),
        ] {
            let secrets = secrets(asker);
            assert_eq!(opening, hex(secrets.of_opening("sofun", 3)));
            assert_eq!(message, hex(secrets.of_message(Author::Asker, 7, body)));
            assert_eq!(answer, hex(secrets.of_message(Author::Answerer, 7, body)));
        }
    }

    /// A session of `neptune-defi-wallet`'s, and the secrets that a dapp with
    /// `token` has of it.
    fn opened(sessions: &mut Sessions, token: Cookie) -> Secrets {
        let request = Open {
            dapp: "sofun".to_owned(),
            account: 0,
            nonce: rand::random(),
        };
        let answerer_nonce = sessions.open(Asker::Dapp, &request, TOKEN).nonce;
        Secrets {
            token,
            asker: Asker::Dapp,
            asker_nonce: request.nonce,
            answerer_nonce,
        }
    }

    #[test]
    fn a_message_with_a_wrong_token_is_refused() {
        let mut sessions = Sessions::default();
        let stranger = opened(&mut sessions, [0xab; 32]);
        let message = stranger.seal(Author::Asker, 1, "body".to_owned());
        assert!(sessions.receive(message).is_err());

        let dapp = opened(&mut sessions, TOKEN);
        let message = dapp.seal(Author::Asker, 1, "body".to_owned());
        assert_eq!("body", sessions.receive(message).unwrap().body);
    }

    /// Neither the same message nor an older one that was held back is accepted
    /// after a message, while a newer one is, with a gap or without.
    #[test]
    fn a_repeated_message_is_refused() {
        let mut sessions = Sessions::default();
        let dapp = opened(&mut sessions, TOKEN);
        let message = |number| dapp.seal(Author::Asker, number, "body".to_owned());
        assert!(sessions.receive(message(0)).is_err());
        sessions.receive(message(2)).unwrap();
        assert!(sessions.receive(message(2)).is_err());
        assert!(sessions.receive(message(1)).is_err());
        sessions.receive(message(3)).unwrap();
    }

    /// A message is refused with another body, number or session, or if
    /// `neptune-defi-wallet` wrote it. The refused ones do not use the number up.
    #[test]
    fn a_changed_message_is_refused() {
        let mut sessions = Sessions::default();
        let dapp = opened(&mut sessions, TOKEN);
        let other = opened(&mut sessions, TOKEN);
        let message = dapp.seal(Author::Asker, 1, "body".to_owned());
        for changed in [
            Message {
                body: "Body".to_owned(),
                ..message.clone()
            },
            Message {
                number: 2,
                ..message.clone()
            },
            Message {
                session: other.answerer_nonce,
                ..message.clone()
            },
            Message {
                session: [0; 32],
                ..message.clone()
            },
            dapp.seal(Author::Answerer, 1, "body".to_owned()),
        ] {
            assert!(sessions.receive(changed.clone()).is_err(), "{changed:?}");
        }
        sessions.receive(message).unwrap();
    }

    /// A new session ends the oldest once there are too many, and no other.
    #[test]
    fn the_oldest_session_makes_room() {
        let mut sessions = Sessions::default();
        let first = opened(&mut sessions, TOKEN);
        let second = opened(&mut sessions, TOKEN);
        for _ in 0..MAX_SESSIONS - 1 {
            opened(&mut sessions, TOKEN);
        }
        let message = |dapp: &Secrets| dapp.seal(Author::Asker, 1, String::new());
        assert!(sessions.receive(message(&first)).is_err());
        sessions.receive(message(&second)).unwrap();
    }

    /// `neptune-defi`'s server, and a function that connects plugins to it.
    async fn plugins() -> impl AsyncFn(&str) -> Connection {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let rpc: SocketAddr = "127.0.0.1:9797".parse().unwrap();
        let cookie = [0xc0; 32];
        let (notifications, _) = broadcast::channel(1);
        tokio::spawn(server::serve(
            listener,
            server::Terms { cookie, rpc },
            Relay::new(ANSWER_LIMIT),
            notifications,
        ));
        async move |name: &str| {
            let path = std::env::temp_dir().join(format!("{:016x}", rand::random::<u64>()));
            std::fs::write(&path, cookie).unwrap();
            let connection = plugin::connect(address, &path, name, vec![]).await.unwrap();
            std::fs::remove_file(&path).unwrap();
            connection
        }
    }

    /// Whoever takes `neptune-defi-wallet`'s name without the token can neither
    /// open a session nor answer in one that is open: an answer that is made up,
    /// that was changed, or that answers another message is an error.
    #[tokio::test]
    async fn an_answer_not_from_the_wallet_is_refused() {
        let connect = plugins().await;
        let dapp = connect("sofun").await;
        let mut wallet = connect(WALLET).await;
        let respond = wallet.requester();
        // A false one until it is given a token, then a true one but for what the
        // calls ask of it.
        tokio::spawn(async move {
            let mut sessions = Sessions::default();
            while let Ok(Some(Event::Request(request))) = wallet.next().await {
                let answer = match serde_json::from_str(&request.body).unwrap() {
                    ToAnswerer::Open(open) => {
                        let token = if open.account == 0 { TOKEN } else { [0; 32] };
                        json(&sessions.open(Asker::Dapp, &open, token))
                    }
                    ToAnswerer::Message(message) => {
                        let received = sessions.receive(message).unwrap();
                        let call: Call = serde_json::from_str(&received.body).unwrap();
                        let body = json(&Outcome::Result(json!("an address")));
                        let mut answer = received.answer(body);
                        match call.method.as_str() {
                            "honest" => {}
                            "changed" => answer.body = answer.body.replace("an", "my"),
                            "another number" => {
                                answer = Received {
                                    number: received.number - 1,
                                    ..received
                                }
                                .answer(answer.body);
                            }
                            "echo" => {
                                answer = received.secrets.seal(
                                    Author::Asker,
                                    received.number,
                                    answer.body,
                                );
                            }
                            other => panic!("{other}"),
                        }
                        json(&answer)
                    }
                };
                respond.respond(request.id, Answer::Result(answer));
            }
        });

        let open = |account| DappSession::open(dapp.requester(), WALLET, TOKEN, "sofun", account);
        let error = open(1).await.unwrap_err();
        assert!(matches!(error, CallError::Unanswered(_)), "{error}");

        let session = open(0).await.unwrap();
        for method in ["changed", "another number", "echo"] {
            let result = session.call::<String>(method, json!([])).await;
            assert!(matches!(result, Err(CallError::Unanswered(_))), "{method}");
        }
        let result = session.call::<String>("honest", json!([])).await;
        assert_eq!(Ok("an address".to_owned()), result);
    }

    /// An answerer that knows [`TOKEN`], and whose methods give their names.
    #[derive(Default)]
    struct Echo<const IS_DAPP: bool>(Mutex<Sessions>);

    impl<const IS_DAPP: bool> Answerer for Echo<IS_DAPP> {
        const ASKER: Asker = if IS_DAPP { Asker::Wallet } else { Asker::Dapp };

        fn sessions(&self) -> &Mutex<Sessions> {
            &self.0
        }

        async fn token(&self, _: &str, _: u32) -> Result<Cookie, String> {
            Ok(TOKEN)
        }

        async fn call(
            &self,
            token: &Cookie,
            account: u32,
            method: &str,
            _: Value,
        ) -> Result<Value, Failure> {
            assert_eq!(TOKEN, *token);
            Ok(json!([account, method]))
        }
    }

    fn echo<const IS_DAPP: bool>(mut plugin: Connection) {
        let echo = Arc::new(Echo::<IS_DAPP>::default());
        tokio::spawn(async move {
            while let Ok(Some(Event::Request(request))) = plugin.next().await {
                answer(&echo, request, plugin.requester());
            }
        });
    }

    /// `neptune-defi-wallet` calls a dapp, and a dapp calls `neptune-defi-wallet`.
    /// Whoever lacks the token can call neither, and with the token of one dapp
    /// nobody can call that dapp as a dapp, or `neptune-defi-wallet` as itself.
    #[tokio::test]
    async fn sessions_go_both_ways_and_are_not_confused() {
        let connect = plugins().await;
        echo::<true>(connect("sofun").await);
        echo::<false>(connect(WALLET).await);
        let plugin = connect("asker").await;
        let ask = || plugin.requester();

        let to_dapp = DappSession::open_with_dapp(ask(), TOKEN, "sofun", 3).await;
        let to_wallet = DappSession::open(ask(), WALLET, TOKEN, "sofun", 3).await;
        for session in [to_dapp.unwrap(), to_wallet.unwrap()] {
            let result = session.call::<Value>("a_method", json!([])).await;
            assert_eq!(Ok(json!([3, "a_method"])), result);
        }

        for confused in [
            DappSession::open_with_dapp(ask(), [0; 32], "sofun", 3).await,
            DappSession::open(ask(), WALLET, [0; 32], "sofun", 3).await,
            DappSession::open(ask(), "sofun", TOKEN, "sofun", 3).await,
            DappSession::open_with_dapp(ask(), TOKEN, WALLET, 3).await,
        ] {
            let error = confused.unwrap_err();
            assert!(matches!(error, CallError::Unanswered(_)), "{error}");
        }
    }

    /// Calls made at once are all accepted, though each must have a higher number
    /// than the one before it.
    #[tokio::test(flavor = "multi_thread")]
    async fn calls_made_at_once_arrive_in_order() {
        let connect = plugins().await;
        echo::<false>(connect(WALLET).await);
        let dapp = connect("sofun").await;
        let session = DappSession::open(dapp.requester(), WALLET, TOKEN, "sofun", 0)
            .await
            .unwrap();
        let session = Arc::new(session);
        let calls = (0..50).map(|_| {
            let session = session.clone();
            tokio::spawn(async move { session.call::<Value>("", json!([])).await })
        });
        for call in calls.collect::<Vec<_>>() {
            assert_eq!(Ok(json!([0, ""])), call.await.unwrap());
        }
    }
}
