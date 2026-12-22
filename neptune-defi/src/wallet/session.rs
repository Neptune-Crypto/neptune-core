//! A dapp's session with `neptune-defi-wallet`, over the requests that
//! `neptune-defi` passes on between plugins.
//!
//! Any plugin can take any name, so the name of a plugin proves nothing. What
//! proves who sent a message is the token of the dapp's connection, which the
//! dapp and `neptune-defi-wallet` both read from the file that
//! `neptune-defi-wallet` wrote when the user connected the dapp. The token itself
//! is never sent.
//!
//! ```text
//! dapp                                        neptune-defi-wallet
//!   |-- open: dapp, account, nonce S --------------->|
//!   |<- nonce W, proof ------------------------------|
//!   |-- message: W, number n, body, proof ---------->|
//!   |<- message: W, number n, body, proof -----------|
//! ```
//!
//! A proof is the HMAC-SHA256, under the token, of these lines, with the nonces
//! in hex:
//!
//! - of the answer to `open`: `neptune-defi-wallet opens`, S, W, the dapp's
//!   name, the account;
//! - of a message from the dapp: `dapp`, S, W, n, the body;
//! - of a message to the dapp: `neptune-defi-wallet`, S, W, n, the body.
//!
//! The dapp's numbers rise, so a message is accepted once. An answer has the
//! number of the message it answers. The body from the dapp is a method and its
//! parameters, and the body to it is a result or an error.
//!
//! The proofs show who wrote a message and that nobody changed it. They hide
//! nothing.

use std::collections::VecDeque;
use std::fmt;
use std::sync::Mutex;

use hmac::Hmac;
use hmac::Mac;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde::Serialize;
use serde_json::Value;
use sha2::Sha256;
use tasm_lib::prelude::Digest;

use super::daemon::Failure;
use crate::cookie::Cookie;
use crate::plugin::bytes_hex;
use crate::plugin::cookie_hex;
use crate::plugin::Nonce;
use crate::plugin::Proof;
use crate::plugin::Requester;

/// The name under which `neptune-defi-wallet` connects to `neptune-defi`.
pub const WALLET: &str = "wallet";

/// How many sessions `neptune-defi-wallet` keeps. The oldest makes room for a new
/// one, and a dapp opens another when it needs one.
// ponytail: a plugin that opens many sessions ends those of the others. Limit the
// sessions of each connection if a dapp ever has reason to do that.
const MAX_SESSIONS: usize = 1024;

/// Who wrote a message.
#[derive(Debug, Clone, Copy)]
enum Author {
    Dapp,
    Wallet,
}

/// What the proofs of one session are computed from.
#[derive(Clone)]
struct Secrets {
    token: Cookie,
    dapp_nonce: Nonce,
    wallet_nonce: Nonce,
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
            cookie_hex(&self.dapp_nonce),
            cookie_hex(&self.wallet_nonce),
        );
        <Hmac<Sha256> as Mac>::new_from_slice(&self.token)
            .expect("HMAC takes a key of any length")
            .chain_update(text)
    }

    fn of_opening(&self, dapp: &str, account: u32) -> Hmac<Sha256> {
        self.mac("neptune-defi-wallet opens", &format!("{dapp}\n{account}"))
    }

    fn of_message(&self, author: Author, number: u64, body: &str) -> Hmac<Sha256> {
        let role = match author {
            Author::Dapp => "dapp",
            Author::Wallet => "neptune-defi-wallet",
        };
        self.mac(role, &format!("{number}\n{body}"))
    }

    fn seal(&self, author: Author, number: u64, body: String) -> Message {
        let proof = self.of_message(author, number, &body);
        Message {
            session: self.wallet_nonce,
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

/// The body of a plugin's request to `neptune-defi-wallet`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum ToWallet {
    Open(Open),
    Message(Message),
}

/// Opens a session for the connection of `dapp` to `account`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Open {
    pub(super) dapp: String,
    pub(super) account: u32,
    #[serde(with = "bytes_hex")]
    nonce: Nonce,
}

/// The answer to [`Open`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Opened {
    #[serde(with = "bytes_hex")]
    nonce: Nonce,
    #[serde(with = "bytes_hex")]
    proof: Proof,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Message {
    /// The session, by `neptune-defi-wallet`'s nonce.
    #[serde(with = "bytes_hex")]
    session: Nonce,
    number: u64,
    body: String,
    #[serde(with = "bytes_hex")]
    proof: Proof,
}

/// The body of a message from the dapp.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Call {
    pub(super) method: String,
    #[serde(default)]
    pub(super) params: Value,
}

/// The body of a message to the dapp.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Outcome {
    Result(Value),
    Error(Failure),
}

/// The sessions that `neptune-defi-wallet` keeps, the oldest first.
#[derive(Debug, Default)]
pub(super) struct Sessions(VecDeque<Session>);

#[derive(Debug)]
struct Session {
    secrets: Secrets,

    /// The hash of the token, by which the state knows the connection.
    token_hash: Digest,

    /// The number of the last message accepted.
    last_number: u64,
}

/// A message that a dapp wrote in its session.
#[derive(Debug)]
pub(super) struct Received {
    secrets: Secrets,
    number: u64,
    pub(super) token_hash: Digest,
    pub(super) body: String,
}

impl Received {
    /// The answer to this message.
    pub(super) fn answer(&self, body: String) -> Message {
        self.secrets.seal(Author::Wallet, self.number, body)
    }
}

impl Sessions {
    /// Open the session that `request` asks for, whose connection has the token
    /// `token`, with the hash `token_hash`.
    pub(super) fn open(&mut self, request: &Open, token: Cookie, token_hash: Digest) -> Opened {
        let secrets = Secrets {
            token,
            dapp_nonce: request.nonce,
            wallet_nonce: rand::random(),
        };
        let proof = secrets.of_opening(&request.dapp, request.account);
        let opened = Opened {
            nonce: secrets.wallet_nonce,
            proof: proof.finalize().into_bytes().into(),
        };
        if self.0.len() == MAX_SESSIONS {
            self.0.pop_front();
        }
        self.0.push_back(Session {
            secrets,
            token_hash,
            last_number: 0,
        });
        opened
    }

    /// Accept `message` if the dapp of its session wrote it and it was not
    /// accepted before.
    pub(super) fn receive(&mut self, message: Message) -> Result<Received, String> {
        let session = self
            .0
            .iter_mut()
            .find(|session| session.secrets.wallet_nonce == message.session)
            .ok_or("there is no such session")?;
        if !session.secrets.is_by(Author::Dapp, &message) {
            return Err("the message does not prove that the dapp wrote it".to_owned());
        }
        if message.number <= session.last_number {
            return Err("the message is not newer than the last one".to_owned());
        }
        session.last_number = message.number;
        Ok(Received {
            secrets: session.secrets.clone(),
            number: message.number,
            token_hash: session.token_hash,
            body: message.body,
        })
    }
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
            Self::Refused(failure) => write!(f, "neptune-defi-wallet refuses: {failure}"),
            Self::Unanswered(reason) => {
                write!(f, "no answer from neptune-defi-wallet: {reason}")
            }
        }
    }
}

impl std::error::Error for CallError {}

/// A dapp's end of a session. It lasts until either program stops, or the user
/// disconnects the dapp.
#[derive(Debug)]
pub struct DappSession {
    requester: Requester,

    /// The name of `neptune-defi-wallet` as a plugin.
    wallet: String,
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
        let dapp_nonce = rand::random();
        let request = json(&ToWallet::Open(Open {
            dapp: dapp.to_owned(),
            account,
            nonce: dapp_nonce,
        }));
        let answer = requester.request(wallet, request).await;
        let Opened { nonce, proof } = read(&answer.map_err(CallError::Unanswered)?)?;
        let secrets = Secrets {
            token,
            dapp_nonce,
            wallet_nonce: nonce,
        };
        if secrets
            .of_opening(dapp, account)
            .verify_slice(&proof)
            .is_err()
        {
            return Err(not_from_wallet());
        }
        Ok(Self {
            requester,
            wallet: wallet.to_owned(),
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
            let message = self.secrets.seal(Author::Dapp, *last_number, body);
            let request = json(&ToWallet::Message(message));
            (*last_number, self.requester.request(&self.wallet, request))
        };

        let answer: Message = read(&answer.await.map_err(CallError::Unanswered)?)?;
        if answer.number != number || !self.secrets.is_by(Author::Wallet, &answer) {
            return Err(not_from_wallet());
        }
        match read(&answer.body)? {
            Outcome::Result(result) => serde_json::from_value(result).map_err(malformed),
            Outcome::Error(failure) => Err(CallError::Refused(failure)),
        }
    }
}

pub(super) fn json(value: &impl Serialize) -> String {
    serde_json::to_string(value).expect("messages are JSON")
}

fn read<R: DeserializeOwned>(json: &str) -> Result<R, CallError> {
    serde_json::from_str(json).map_err(malformed)
}

fn malformed(error: serde_json::Error) -> CallError {
    CallError::Unanswered(format!("the answer is malformed: {error}"))
}

fn not_from_wallet() -> CallError {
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
    use crate::plugin::Answer;
    use crate::plugin::Connection;
    use crate::plugin::Event;

    const TOKEN: Cookie = [0xaa; 32];

    /// The proofs equal values that Python's `hmac` gives.
    #[test]
    fn the_proofs_equal_fixed_vectors() {
        let secrets = Secrets {
            token: TOKEN,
            dapp_nonce: [0xbb; 32],
            wallet_nonce: [0xcc; 32],
        };
        let hex = |mac: Hmac<Sha256>| cookie_hex(&mac.finalize().into_bytes());
        assert_eq!(
            "86949fa756dc766953823a1f7997215aa90862c7a3e4fb01694c1ff0075bc108",
            hex(secrets.of_opening("sofun", 3))
        );
        let body = "a\nbody";
        assert_eq!(
            "c91aee0d7f2eabb79253650f8697fe60e23f6253836e1539de03a074d33578f2",
            hex(secrets.of_message(Author::Dapp, 7, body))
        );
        assert_eq!(
            "1de2a43269cec98f81517a4f017c135c904d2835d4e3b1be04c31a767bf48df8",
            hex(secrets.of_message(Author::Wallet, 7, body))
        );
    }

    /// A session of `neptune-defi-wallet`'s, and the secrets that a dapp with
    /// `token` has of it.
    fn opened(sessions: &mut Sessions, token: Cookie) -> Secrets {
        let request = Open {
            dapp: "sofun".to_owned(),
            account: 0,
            nonce: rand::random(),
        };
        let wallet_nonce = sessions.open(&request, TOKEN, Digest::default()).nonce;
        Secrets {
            token,
            dapp_nonce: request.nonce,
            wallet_nonce,
        }
    }

    #[test]
    fn a_message_with_a_wrong_token_is_refused() {
        let mut sessions = Sessions::default();
        let stranger = opened(&mut sessions, [0xab; 32]);
        let message = stranger.seal(Author::Dapp, 1, "body".to_owned());
        assert!(sessions.receive(message).is_err());

        let dapp = opened(&mut sessions, TOKEN);
        let message = dapp.seal(Author::Dapp, 1, "body".to_owned());
        assert_eq!("body", sessions.receive(message).unwrap().body);
    }

    /// Neither the same message nor an older one that was held back is accepted
    /// after a message, while a newer one is, with a gap or without.
    #[test]
    fn a_repeated_message_is_refused() {
        let mut sessions = Sessions::default();
        let dapp = opened(&mut sessions, TOKEN);
        let message = |number| dapp.seal(Author::Dapp, number, "body".to_owned());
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
        let message = dapp.seal(Author::Dapp, 1, "body".to_owned());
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
                session: other.wallet_nonce,
                ..message.clone()
            },
            Message {
                session: [0; 32],
                ..message.clone()
            },
            dapp.seal(Author::Wallet, 1, "body".to_owned()),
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
        let message = |dapp: &Secrets| dapp.seal(Author::Dapp, 1, String::new());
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
                    ToWallet::Open(open) => {
                        let token = if open.account == 0 { TOKEN } else { [0; 32] };
                        json(&sessions.open(&open, token, Digest::default()))
                    }
                    ToWallet::Message(message) => {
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
                                    Author::Dapp,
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

    /// Calls made at once are all accepted, though each must have a higher number
    /// than the one before it.
    #[tokio::test(flavor = "multi_thread")]
    async fn calls_made_at_once_arrive_in_order() {
        let connect = plugins().await;
        let dapp = connect("sofun").await;
        let mut wallet = connect(WALLET).await;
        let respond = wallet.requester();
        tokio::spawn(async move {
            let mut sessions = Sessions::default();
            while let Ok(Some(Event::Request(request))) = wallet.next().await {
                let answer = match serde_json::from_str(&request.body).unwrap() {
                    ToWallet::Open(open) => {
                        Ok(json(&sessions.open(&open, TOKEN, Digest::default())))
                    }
                    ToWallet::Message(message) => sessions
                        .receive(message)
                        .map(|received| json(&received.answer(json(&Outcome::Result(json!(1)))))),
                };
                let answer = answer.map_or_else(Answer::Error, Answer::Result);
                respond.respond(request.id, answer);
            }
        });
        let session = DappSession::open(dapp.requester(), WALLET, TOKEN, "sofun", 0)
            .await
            .unwrap();
        let session = std::sync::Arc::new(session);
        let calls = (0..50).map(|_| {
            let session = session.clone();
            tokio::spawn(async move { session.call::<u32>("", json!([])).await })
        });
        for call in calls.collect::<Vec<_>>() {
            assert_eq!(Ok(1), call.await.unwrap());
        }
    }
}
