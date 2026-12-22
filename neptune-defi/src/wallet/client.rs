//! The connection between a user's client and `neptune-defi-wallet`.
//!
//! A *user's client* is a program with which the user operates
//! `neptune-defi-wallet`, such as a desktop wallet, a web server that serves a
//! browser, or `neptune-defi-wallet-cli`. It connects over TCP, and the two
//! exchange JSON objects, one per line. They begin with a handshake, in which
//! each proves to the other that it knows the cookie of `neptune-defi-wallet`,
//! which only the user can read. The cookie itself is never sent.
//!
//! ```text
//! client                                 neptune-defi-wallet
//!    |-- hello: protocol, nonce ------------->|
//!    |<- challenge: protocol, nonce, proof ---|
//!    |-- proof ------------------------------>|
//!    |<- welcome -----------------------------|
//!    |-- request ---------------------------->|
//!    |<- response ----------------------------|
//! ```
//!
//! The proofs are HMAC-SHA256 under the cookie, of these lines of text, joined
//! by newlines, with the nonces in lowercase hex:
//!
//! - that of `neptune-defi-wallet`: `neptune-defi-wallet`, the client's nonce,
//!   the nonce of `neptune-defi-wallet`, and its address and port on this
//!   connection;
//! - the client's: `neptune-defi-wallet-client`, and the same nonces, address
//!   and port.
//!
//! Each side takes the address and port from its own end of the connection. So
//! a process that listens elsewhere and forwards the handshake to
//! `neptune-defi-wallet` is found out. The messages after the handshake are
//! neither encrypted nor authenticated.
//!
//! The requests and responses are those of JSON-RPC 2.0, and [`super::api`] has
//! the methods. `neptune-defi-wallet` answers the requests of one connection one
//! after another, in the order in which they arrive. A client that wants several
//! answered at once opens several connections.

use std::io;
use std::net::Ipv4Addr;
use std::net::SocketAddr;

use neptune_primitives::data_directory::DataDirectory;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde::Serialize;
use serde_json::json;
use serde_json::Value;
use tokio::io::AsyncReadExt;
use tokio::io::BufReader;
use tokio::net::TcpStream;
use tokio::sync::Mutex;

use super::api;
use super::approval::prove;
use super::session::CallError;
use super::session::Outcome;
use crate::cookie::Cookie;
use crate::plugin::bytes_hex;
use crate::plugin::read_line;
use crate::plugin::read_message;
use crate::plugin::send;
use crate::plugin::Nonce;
use crate::plugin::Proof;
use crate::plugin::Transcript;
use crate::plugin::HANDSHAKE_TIMEOUT;
use crate::plugin::MAX_HANDSHAKE_LENGTH;

/// The version of this protocol. A client states the version it speaks, and
/// `neptune-defi-wallet` refuses any other.
pub const PROTOCOL_VERSION: u32 = 1;

/// What the two proofs begin with.
const WALLET_ROLE: &str = "neptune-defi-wallet";
const CLIENT_ROLE: &str = "neptune-defi-wallet-client";

/// A client's message in the handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum FromClient {
    Hello {
        protocol: u32,
        #[serde(with = "bytes_hex")]
        nonce: Nonce,
    },
    Proof(#[serde(with = "bytes_hex")] Proof),
}

/// A message of `neptune-defi-wallet` in the handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ToClient {
    Challenge {
        protocol: u32,
        #[serde(with = "bytes_hex")]
        nonce: Nonce,
        #[serde(with = "bytes_hex")]
        proof: Proof,
    },
    Welcome {},

    /// The client is refused, for the reason given, and the connection closes.
    Refused(String),
}

/// The response to a request.
#[derive(Debug, Deserialize)]
struct Response {
    id: Value,
    #[serde(flatten)]
    outcome: Outcome,
}

/// A client's end of a connection to `neptune-defi-wallet`.
#[derive(Debug)]
pub struct UserClient(Mutex<Option<Open>>);

/// A connection on which every request was answered.
#[derive(Debug)]
struct Open {
    stream: BufReader<TcpStream>,

    /// The id of the last request.
    last_id: u64,
}

impl UserClient {
    /// Connect to the `neptune-defi-wallet` that runs on this machine, listens on
    /// `port`, and keeps its files in `data_directory`. The error is for the user.
    pub async fn open(data_directory: &DataDirectory, port: u16) -> Result<Self, String> {
        let path = api::cookie_path(data_directory);
        let cookie = std::fs::read(&path).map_err(|error| {
            format!(
                "cannot read neptune-defi-wallet's cookie in {}; is it running? {error}",
                path.display()
            )
        })?;
        let cookie = cookie
            .try_into()
            .map_err(|_| format!("{} does not hold 32 bytes", path.display()))?;
        Self::connect((Ipv4Addr::LOCALHOST, port).into(), &cookie)
            .await
            .map_err(|error| format!("cannot reach neptune-defi-wallet; is it running? {error}"))
    }

    /// Connect to the `neptune-defi-wallet` that listens on `address` and wrote
    /// `cookie`.
    ///
    /// The result is a connection if and only if what listens on `address`
    /// proves that it knows the cookie, and then welcomes the client.
    pub async fn connect(address: SocketAddr, cookie: &Cookie) -> io::Result<Self> {
        let nonce = rand::random();
        let mut stream = BufReader::new(TcpStream::connect(address).await?);
        let address = stream.get_ref().peer_addr()?;
        let protocol = PROTOCOL_VERSION;
        send(&mut stream, &FromClient::Hello { protocol, nonce }).await?;

        let (listener_nonce, wallets_proof) = match receive(&mut stream).await? {
            ToClient::Challenge { nonce, proof, .. } => (nonce, proof),
            other => return Err(out_of_place("a challenge", &other)),
        };
        let transcript = Transcript {
            cookie,
            opener_nonce: nonce,
            listener_nonce,
            address,
        };
        if !transcript.is_proof(WALLET_ROLE, &wallets_proof) {
            return Err(io::Error::other(format!(
                "what listens on {address} does not know the cookie of neptune-defi-wallet"
            )));
        }

        let proof = FromClient::Proof(transcript.proof(CLIENT_ROLE));
        send(&mut stream, &proof).await?;
        match receive(&mut stream).await? {
            ToClient::Welcome {} => Ok(Self(Mutex::new(Some(Open { stream, last_id: 0 })))),
            other => Err(out_of_place("a welcome", &other)),
        }
    }

    /// The result of `method` with the parameters `params`, an array, an object,
    /// or null if there are none. A call waits for the ones made before it.
    ///
    /// If the returned future is dropped before it is done, the connection
    /// closes, since the response could be taken for that of a later call.
    pub async fn call<R: DeserializeOwned>(
        &self,
        method: &str,
        params: impl Serialize,
    ) -> Result<R, CallError> {
        let unanswered = |error: io::Error| CallError::Unanswered(error.to_string());
        let params = serde_json::to_value(params).expect("parameters are JSON");

        let mut connection = self.0.lock().await;
        let mut open = connection
            .take()
            .ok_or_else(|| CallError::Unanswered("the connection is closed".to_owned()))?;
        open.last_id += 1;
        let id = open.last_id;
        let request = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
        send(&mut open.stream, &request).await.map_err(unanswered)?;
        let line = read_line(&mut open.stream).await.map_err(unanswered)?;
        let line = line.ok_or_else(|| CallError::Unanswered("the connection closed".to_owned()))?;
        let response: Response = serde_json::from_str(&line).map_err(malformed)?;
        if response.id != json!(id) {
            return Err(CallError::Unanswered(
                "the answer is to another call".to_owned(),
            ));
        }
        *connection = Some(open);

        match response.outcome {
            Outcome::Result(result) => serde_json::from_value(result).map_err(malformed),
            Outcome::Error(failure) => Err(CallError::Refused(failure)),
        }
    }
}

impl UserClient {
    /// The result of `method` with the parameters `params`, which takes the
    /// password that the user typed, `password`. The password is not sent.
    pub async fn call_with_password<R: DeserializeOwned>(
        &self,
        password: &str,
        method: &str,
        params: impl Serialize,
    ) -> Result<R, CallError> {
        let given = self.call("defi_passwordNonce", Value::Null).await?;
        let params = serde_json::to_string(&params).expect("parameters are JSON");
        let request = prove(password, &given, method, params).map_err(CallError::Unanswered)?;
        self.call("defi_withPassword", request).await
    }
}

fn malformed(error: serde_json::Error) -> CallError {
    CallError::Unanswered(format!("the answer is malformed: {error}"))
}

/// The next message of a handshake, unless it is a refusal.
async fn receive(stream: &mut BufReader<TcpStream>) -> io::Result<ToClient> {
    // The other side has not proved who it is, so the line has a limit.
    let mut limited = (&mut *stream).take(MAX_HANDSHAKE_LENGTH);
    match read_message(&mut limited).await.map_err(io::Error::other)? {
        ToClient::Refused(reason) => Err(io::Error::other(format!(
            "neptune-defi-wallet refused the client: {reason}"
        ))),
        message => Ok(message),
    }
}

fn out_of_place(expected: &str, got: &ToClient) -> io::Error {
    io::Error::other(format!("expected {expected}, got {got:?}"))
}

/// The handshake of `neptune-defi-wallet` with the client on `stream`.
///
/// It succeeds if and only if the client speaks this protocol and proves in time
/// that it knows `cookie`; the client is then welcomed. Otherwise it is refused,
/// for the reason returned.
pub(super) async fn admit(stream: &mut TcpStream, cookie: &Cookie) -> Result<(), String> {
    let admitted = tokio::time::timeout(HANDSHAKE_TIMEOUT, check(stream, cookie))
        .await
        .unwrap_or_else(|_| Err("no handshake within 5 seconds".to_owned()));
    let answer = match &admitted {
        Ok(()) => ToClient::Welcome {},
        Err(reason) => ToClient::Refused(reason.clone()),
    };
    let sent = send(stream, &answer).await;
    admitted?;
    sent.map_err(|error| error.to_string())
}

/// Challenge the client on `stream`, and check its proof.
async fn check(stream: &mut TcpStream, cookie: &Cookie) -> Result<(), String> {
    let address = stream.local_addr().map_err(|error| error.to_string())?;
    let (read, mut write) = stream.split();
    // A client sends nothing after its proof until it is welcomed, so dropping
    // the reader loses nothing.
    let mut read = BufReader::new(read.take(MAX_HANDSHAKE_LENGTH));

    let opener_nonce = match read_message(&mut read).await {
        Ok(FromClient::Hello { protocol, nonce }) if protocol == PROTOCOL_VERSION => nonce,
        Ok(FromClient::Hello { protocol, .. }) => {
            return Err(format!(
                "protocol {protocol} is not supported; neptune-defi-wallet speaks \
                 {PROTOCOL_VERSION}"
            ));
        }
        Ok(FromClient::Proof(_)) => return Err("not a hello, but a proof".to_owned()),
        Err(error) => return Err(format!("not a hello: {error}")),
    };

    let transcript = Transcript {
        cookie,
        opener_nonce,
        listener_nonce: rand::random(),
        address,
    };
    let challenge = ToClient::Challenge {
        protocol: PROTOCOL_VERSION,
        nonce: transcript.listener_nonce,
        proof: transcript.proof(WALLET_ROLE),
    };
    send(&mut write, &challenge)
        .await
        .map_err(|error| error.to_string())?;

    match read_message(&mut read).await {
        Ok(FromClient::Proof(proof)) if transcript.is_proof(CLIENT_ROLE, &proof) => Ok(()),
        Ok(FromClient::Proof(_)) => Err("wrong cookie".to_owned()),
        Ok(FromClient::Hello { .. }) => Err("not a proof, but a hello".to_owned()),
        Err(error) => Err(format!("not a proof: {error}")),
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncBufReadExt;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    use super::*;
    use crate::plugin::cookie_hex;
    use crate::wallet::api::PasswordNonce;
    use crate::wallet::keys::password_key;

    const COOKIE: Cookie = [0xc0; 32];

    async fn listen() -> (TcpListener, SocketAddr) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        (listener, address)
    }

    /// The handshake of `neptune-defi-wallet` with the next to connect.
    async fn admit_next(listener: &TcpListener) -> Result<TcpStream, String> {
        let (mut stream, _) = listener.accept().await.unwrap();
        admit(&mut stream, &COOKIE).await.map(|()| stream)
    }

    /// The values are those of Python's `hmac` for the texts that the module's
    /// documentation gives.
    #[test]
    fn the_proofs_equal_fixed_vectors() {
        let cookie = std::array::from_fn(|i| i as u8);
        let transcript = Transcript {
            cookie: &cookie,
            opener_nonce: [0x11; 32],
            listener_nonce: [0x22; 32],
            address: "127.0.0.1:9803".parse().unwrap(),
        };
        assert_eq!(
            "4f791ba8689202e1dfa467b22ebd046f3c05223113e3caa42f5214f226139fba",
            cookie_hex(&transcript.proof(WALLET_ROLE))
        );
        assert_eq!(
            "187ab3d04e0426c38caf29dc2eeb310eb24002a53a4c0a01395c6db021b97ec6",
            cookie_hex(&transcript.proof(CLIENT_ROLE))
        );
    }

    /// The JSON that a client in any language reads and writes.
    #[test]
    fn messages_have_the_documented_json_form() {
        let (nonce, proof) = ([0x0a; 32], [0xf0; 32]);
        let (nonce_hex, proof_hex) = ("0a".repeat(32), "f0".repeat(32));
        let protocol = 1;
        for (message, expected) in [
            (
                FromClient::Hello { protocol, nonce },
                json!({ "hello": { "protocol": 1, "nonce": nonce_hex } }),
            ),
            (FromClient::Proof(proof), json!({ "proof": proof_hex })),
        ] {
            assert_eq!(expected, serde_json::to_value(&message).unwrap());
            assert_eq!(message, serde_json::from_value(expected).unwrap());
        }
        let challenge = ToClient::Challenge {
            protocol,
            nonce,
            proof,
        };
        for (message, expected) in [
            (
                challenge,
                json!({ "challenge": { "protocol": 1, "nonce": nonce_hex, "proof": proof_hex } }),
            ),
            (ToClient::Welcome {}, json!({ "welcome": {} })),
            (
                ToClient::Refused("no".to_owned()),
                json!({ "refused": "no" }),
            ),
        ] {
            assert_eq!(expected, serde_json::to_value(&message).unwrap());
            assert_eq!(message, serde_json::from_value(expected).unwrap());
        }
    }

    /// A client gets the result or the error of each call, null among the
    /// results. A response to another call ends the connection.
    #[tokio::test]
    async fn a_call_gets_its_own_response() {
        let (listener, address) = listen().await;
        let wallet = tokio::spawn(async move {
            let mut stream = BufReader::new(admit_next(&listener).await.unwrap());
            for response in [
                r#"{"jsonrpc":"2.0","id":1,"result":[7]}"#,
                r#"{"jsonrpc":"2.0","id":2,"result":null}"#,
                r#"{"jsonrpc":"2.0","id":3,"error":{"code":-32000,"message":"no"}}"#,
                r#"{"jsonrpc":"2.0","id":3,"result":[7]}"#,
            ] {
                let line = read_line(&mut stream).await.unwrap().unwrap();
                let request: Value = serde_json::from_str(&line).unwrap();
                assert_eq!("a_method", request["method"]);
                assert_eq!(json!([1]), request["params"]);
                let response = format!("{response}\n");
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });
        let client = UserClient::connect(address, &COOKIE).await.unwrap();
        let call = || client.call::<Value>("a_method", [1]);
        assert_eq!(Ok(json!([7])), call().await);
        assert_eq!(Ok(Value::Null), call().await);
        assert!(matches!(call().await, Err(CallError::Refused(_))));
        for _ in 0..2 {
            assert!(matches!(call().await, Err(CallError::Unanswered(_))));
        }
        wallet.await.unwrap();
    }

    /// A program that does not know the cookie is refused, and so is a web page
    /// that a browser lets post to the port.
    #[tokio::test]
    async fn a_client_without_the_cookie_is_refused() {
        let (listener, address) = listen().await;

        // It ignores that the proof of neptune-defi-wallet looks wrong to it.
        let guess = async {
            let mut stream = BufReader::new(TcpStream::connect(address).await.unwrap());
            let (protocol, nonce) = (PROTOCOL_VERSION, [1; 32]);
            let hello = FromClient::Hello { protocol, nonce };
            send(&mut stream, &hello).await.unwrap();
            let ToClient::Challenge { nonce: theirs, .. } = receive(&mut stream).await.unwrap()
            else {
                panic!("not a challenge");
            };
            let transcript = Transcript {
                cookie: &[0xc1; 32],
                opener_nonce: nonce,
                listener_nonce: theirs,
                address,
            };
            let proof = FromClient::Proof(transcript.proof(CLIENT_ROLE));
            send(&mut stream, &proof).await.unwrap();
            receive(&mut stream).await.unwrap_err().to_string()
        };
        let (admitted, answer) = tokio::join!(admit_next(&listener), guess);
        assert_eq!("wrong cookie", admitted.unwrap_err());
        assert!(answer.contains("wrong cookie"), "{answer}");

        let page = async {
            let mut stream = TcpStream::connect(address).await.unwrap();
            let post = b"POST / HTTP/1.1\r\n\r\n{\"method\":\"defi_status\"}\n";
            stream.write_all(post).await.unwrap();
            stream
        };
        let (admitted, _stream) = tokio::join!(admit_next(&listener), page);
        assert!(admitted.unwrap_err().starts_with("not a hello"));
    }

    /// The client's proof is not accepted if it is the one that
    /// `neptune-defi-wallet` sent, or one that an earlier connection accepted.
    #[tokio::test]
    async fn a_proof_of_another_role_or_connection_is_refused() {
        let (listener, address) = listen().await;
        let nonce = [1; 32];
        let mut accepted: Option<Proof> = None;
        for is_first in [true, false, false] {
            let earlier = accepted;
            let shake = async {
                let mut stream = BufReader::new(TcpStream::connect(address).await.unwrap());
                let protocol = PROTOCOL_VERSION;
                send(&mut stream, &FromClient::Hello { protocol, nonce })
                    .await
                    .unwrap();
                let ToClient::Challenge {
                    nonce: theirs,
                    proof: wallets,
                    ..
                } = receive(&mut stream).await.unwrap()
                else {
                    panic!("not a challenge");
                };
                let transcript = Transcript {
                    cookie: &COOKIE,
                    opener_nonce: nonce,
                    listener_nonce: theirs,
                    address,
                };
                let proof = if is_first {
                    transcript.proof(CLIENT_ROLE)
                } else {
                    earlier.unwrap_or(wallets)
                };
                send(&mut stream, &FromClient::Proof(proof)).await.unwrap();
                (proof, receive(&mut stream).await.is_ok())
            };
            let (_, (proof, is_welcome)) = tokio::join!(admit_next(&listener), shake);
            assert_eq!(is_first, is_welcome);
            // The second round repeats the accepted proof, the third reflects.
            accepted = is_first.then_some(proof);
        }
    }

    /// A process that listens on a port of its own, and forwards the handshake
    /// both ways, is found out by the client, which then sends no proof.
    #[tokio::test]
    async fn a_forwarded_handshake_fails() {
        let (listener, address) = listen().await;
        let (between, between_address) = listen().await;
        let forward = async {
            let (mut client, _) = between.accept().await.unwrap();
            let mut wallet = TcpStream::connect(address).await.unwrap();
            tokio::io::copy_bidirectional(&mut client, &mut wallet).await
        };
        let (admitted, result, _) = tokio::join!(
            admit_next(&listener),
            UserClient::connect(between_address, &COOKIE),
            forward,
        );
        assert!(admitted.unwrap_err().starts_with("not a proof"));
        let error = result.unwrap_err().to_string();
        assert!(error.contains("does not know the cookie"), "{error}");
    }

    /// What `neptune-defi-wallet` receives from a client that connects and calls a
    /// method that takes the password contains neither the cookie nor the
    /// password, nor the keys derived from it.
    #[tokio::test]
    async fn no_secret_is_sent() {
        const PASSWORD: &str = "open sesame";
        let given = PasswordNonce {
            nonce: [1; 32],
            salt: [2; 16],
            rounds: 210_000,
        };
        let (listener, address) = listen().await;
        let wallet = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read, mut write) = stream.into_split();
            let mut lines = BufReader::new(read).lines();
            let hello = lines.next_line().await.unwrap().unwrap();
            let FromClient::Hello { nonce, .. } = serde_json::from_str(&hello).unwrap() else {
                panic!("not a hello: {hello}");
            };
            let transcript = Transcript {
                cookie: &COOKIE,
                opener_nonce: nonce,
                listener_nonce: rand::random(),
                address,
            };
            let challenge = ToClient::Challenge {
                protocol: PROTOCOL_VERSION,
                nonce: transcript.listener_nonce,
                proof: transcript.proof(WALLET_ROLE),
            };
            send(&mut write, &challenge).await.unwrap();
            let proof = lines.next_line().await.unwrap().unwrap();
            send(&mut write, &ToClient::Welcome {}).await.unwrap();
            let mut received = vec![hello, proof];
            for (id, result) in [(1, json!(given)), (2, json!("sent"))] {
                received.push(lines.next_line().await.unwrap().unwrap());
                let response = json!({ "jsonrpc": "2.0", "id": id, "result": result });
                send(&mut write, &response).await.unwrap();
            }
            received
        });
        let client = UserClient::connect(address, &COOKIE).await.unwrap();
        let sent = client.call_with_password(PASSWORD, "defi_send", [1]).await;
        assert_eq!(Ok("sent".to_owned()), sent);

        let key = password_key(PASSWORD, &given.salt, given.rounds);
        let received = wallet.await.unwrap();
        assert!(received[3].contains("defi_send"));
        for line in received {
            for secret in [&cookie_hex(&COOKIE), &cookie_hex(key.as_ref()), PASSWORD] {
                assert!(!line.to_lowercase().contains(secret), "{line}");
            }
        }
    }

    /// A program that connects and says nothing is refused after 5 seconds.
    #[tokio::test]
    async fn a_client_that_says_nothing_is_refused_in_time() {
        let (listener, address) = listen().await;
        let _silent = TcpStream::connect(address).await.unwrap();
        let refused = admit_next(&listener).await.unwrap_err();
        assert_eq!("no handshake within 5 seconds", refused);
    }
}
