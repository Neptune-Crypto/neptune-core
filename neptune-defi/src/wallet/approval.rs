//! The proof that the user typed the password, which a request that spends
//! carries in place of the password.
//!
//! ```text
//! user's client                              neptune-defi-wallet
//!    |-- defi_passwordNonce --------------------->|
//!    |<- nonce N, salt, rounds -------------------|
//!    |   the user types the password              |
//!    |-- defi_withPassword: N, method, params, -->|
//!    |                      proof                 |
//!    |<- the result of the method ----------------|
//! ```
//!
//! - K, 32 bytes, is PBKDF2-HMAC-SHA512 of the password in UTF-8, with the salt
//!   and the number of rounds given. It is the key that encrypts the key file.
//! - A, the *approval key*, is HMAC-SHA256 under K of the text `approval`.
//! - The proof is HMAC-SHA256 under A of three parts, joined by newlines: N in
//!   lowercase hex, the method, and the parameters.
//!
//! The parameters are JSON, sent as a string, so that both sides compute the
//! proof of the same text. A proof is for one method with its parameters, and
//! since `neptune-defi-wallet` accepts a nonce once, it is accepted once. A
//! program between the user and `neptune-defi-wallet`, such as a web server,
//! passes the nonce and the proof on, and does not learn the password.
//!
//! `neptune-defi-wallet` keeps A, but neither the password nor K.

use std::collections::VecDeque;
use std::fmt;
use std::path::Path;

use hmac::Hmac;
use hmac::Mac;
use sha2::Sha256;
use zeroize::Zeroizing;

use super::api;
use super::keys::key_file_salt;
use super::keys::password_key;
use super::keys::KeyError;
use super::keys::KEY_FILE_PBKDF2_ROUNDS;
use super::keys::KEY_FILE_SALT_LEN;
use crate::plugin::cookie_hex;
use crate::plugin::Nonce;
use crate::plugin::Proof;

/// How many nonces wait for their proofs at once. The oldest makes room for a
/// new one.
const MAX_NONCES: usize = 1024;

/// The key A, under which the proofs are computed.
struct ApprovalKey(Zeroizing<[u8; 32]>);

impl ApprovalKey {
    fn derive(password: &str, salt: &[u8], rounds: u32) -> Self {
        let key = password_key(password, salt, rounds);
        let approval = mac(key.as_ref()).chain_update("approval").finalize();
        Self(Zeroizing::new(approval.into_bytes().into()))
    }

    /// The MAC of a call. Only the parameters, which come last, may contain a
    /// newline, since no method's name does.
    fn of_call(&self, nonce: &Nonce, method: &str, params: &str) -> Hmac<Sha256> {
        let nonce = cookie_hex(nonce);
        mac(self.0.as_ref()).chain_update(format!("{nonce}\n{method}\n{params}"))
    }
}

fn mac(key: &[u8]) -> Hmac<Sha256> {
    <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC takes a key of any length")
}

/// The request that calls `method` with the JSON `params`, and proves that the
/// user typed `password`, for the nonce that `defi_passwordNonce` gave.
///
/// Fewer rounds than a key file has are refused, since whoever sees the proof
/// could then try passwords faster.
pub fn prove(
    password: &str,
    given: &api::PasswordNonce,
    method: &str,
    params: String,
) -> Result<api::WithPasswordRequest, String> {
    if given.rounds < KEY_FILE_PBKDF2_ROUNDS {
        return Err(format!("{} rounds protect no password", given.rounds));
    }
    let key = ApprovalKey::derive(password, &given.salt, given.rounds);
    let proof = key.of_call(&given.nonce, method, &params).finalize();
    Ok(api::WithPasswordRequest {
        nonce: given.nonce,
        method: method.to_owned(),
        params,
        proof: proof.into_bytes().into(),
    })
}

/// What `neptune-defi-wallet` checks the proofs with.
pub struct Approver {
    key: ApprovalKey,
    salt: [u8; KEY_FILE_SALT_LEN],

    /// The nonces given and not yet used, the oldest first.
    nonces: VecDeque<Nonce>,
}

impl fmt::Debug for Approver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Approver(..)")
    }
}

impl Approver {
    /// The approver for the encrypted key file at `path`, which `password` opens.
    pub fn new(path: &Path, password: &str) -> Result<Self, KeyError> {
        let salt = key_file_salt(path)?;
        Ok(Self::with_salt(salt, password))
    }

    pub(super) fn with_salt(salt: [u8; KEY_FILE_SALT_LEN], password: &str) -> Self {
        Self {
            key: ApprovalKey::derive(password, &salt, KEY_FILE_PBKDF2_ROUNDS),
            salt,
            nonces: VecDeque::new(),
        }
    }

    /// A new nonce, for one proof.
    pub(super) fn nonce(&mut self) -> api::PasswordNonce {
        if self.nonces.len() == MAX_NONCES {
            self.nonces.pop_front();
        }
        let nonce = rand::random();
        self.nonces.push_back(nonce);
        api::PasswordNonce {
            nonce,
            salt: self.salt,
            rounds: KEY_FILE_PBKDF2_ROUNDS,
        }
    }

    /// Accept `request` if its nonce was given and not used before, and its proof
    /// is right. Either way the nonce is used.
    pub(super) fn check(&mut self, request: &api::WithPasswordRequest) -> Result<(), &'static str> {
        let position = self.nonces.iter().position(|nonce| *nonce == request.nonce);
        position
            .and_then(|position| self.nonces.remove(position))
            .ok_or("the nonce for the password's proof is unknown or used")?;
        self.key
            .of_call(&request.nonce, &request.method, &request.params)
            .verify_slice(&request.proof as &Proof)
            .map_err(|_| "the password is wrong")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWORD: &str = "p\u{e4}ssword";

    fn approver() -> Approver {
        Approver::with_salt([7; KEY_FILE_SALT_LEN], PASSWORD)
    }

    fn approve(password: &str, given: &api::PasswordNonce) -> api::WithPasswordRequest {
        let params = r#"["id","hash"]"#.to_owned();
        prove(password, given, "defi_approve", params).unwrap()
    }

    /// The values are those of the cryptography interface of browsers,
    /// `crypto.subtle`.
    #[test]
    fn the_proofs_equal_fixed_vectors() {
        assert_eq!(
            "03d4da8158d514c33b11f83a8d17d10ad237d09629c6642f79990973aaef8e53",
            cookie_hex(approver().key.0.as_ref())
        );
        let given = api::PasswordNonce {
            nonce: [0x11; 32],
            salt: [7; KEY_FILE_SALT_LEN],
            rounds: 210_000,
        };
        assert_eq!(
            "cd8671316d0632f7a61a1ccf5858c269f4f6d346b7226d47d48bbf595f6b7d29",
            cookie_hex(&approve(PASSWORD, &given).proof)
        );
    }

    #[test]
    fn a_proof_works_once() {
        let mut approver = approver();
        let (first, second) = (approver.nonce(), approver.nonce());
        let (first, second) = (approve(PASSWORD, &first), approve(PASSWORD, &second));
        assert_eq!(Ok(()), approver.check(&second));
        assert_eq!(Ok(()), approver.check(&first));
        for request in [first, second] {
            assert!(approver.check(&request).is_err());
        }
    }

    /// Nor does a nonce serve a second attempt after a wrong proof.
    #[test]
    fn a_proof_fits_one_request() {
        type Change = fn(&mut api::WithPasswordRequest);
        let mut approver = approver();
        let changes: [Change; 3] = [
            |request| request.method = "defi_send".to_owned(),
            |request| request.params.push(' '),
            |request| request.proof[0] ^= 1,
        ];
        for change in changes {
            let request = approve(PASSWORD, &approver.nonce());
            let mut changed = request.clone();
            change(&mut changed);
            assert_eq!(Err("the password is wrong"), approver.check(&changed));
            assert!(approver.check(&request).is_err());
        }
    }

    #[test]
    fn a_wrong_password_or_a_nonce_never_given_is_refused() {
        let mut approver = approver();
        for wrong in ["", "password"] {
            let request = approve(wrong, &approver.nonce());
            assert_eq!(Err("the password is wrong"), approver.check(&request));
        }
        let given = api::PasswordNonce {
            nonce: rand::random(),
            ..approver.nonce()
        };
        assert!(approver.check(&approve(PASSWORD, &given)).is_err());
    }

    #[test]
    fn a_client_refuses_too_few_rounds() {
        let given = api::PasswordNonce {
            rounds: KEY_FILE_PBKDF2_ROUNDS - 1,
            ..approver().nonce()
        };
        assert!(prove(PASSWORD, &given, "defi_approve", String::new()).is_err());
    }

    #[test]
    fn the_oldest_nonce_makes_room() {
        let mut approver = approver();
        let (oldest, next) = (approver.nonce(), approver.nonce());
        for _ in 0..MAX_NONCES - 1 {
            approver.nonce();
        }
        assert!(approver.check(&approve(PASSWORD, &oldest)).is_err());
        assert_eq!(Ok(()), approver.check(&approve(PASSWORD, &next)));
    }
}
