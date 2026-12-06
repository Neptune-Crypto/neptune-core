//! The lock-script-hash address: a receiving address that names the lock
//! script hash of the UTXOs sent to it, in place of the post-image from which
//! a receiving address derives a hash lock.

use std::fmt;

use bech32::FromBase32;
use bech32::ToBase32;
use bech32::Variant;
use neptune_consensus::transaction::announcement::Announcement;
use neptune_primitives::network::Network;
use neptune_wallet::address::generation_address::GenerationReceivingAddress;
use neptune_wallet::utxo_notification::UtxoNotificationPayload;
use serde::Deserialize;
use serde::Serialize;
use tasm_lib::prelude::Digest;
use tasm_lib::triton_vm::prelude::*;
use tasm_lib::twenty_first::math::lattice;

/// The human-readable part of a lock-script-hash address, to which the
/// network's character is appended: Neptune Oxfoi-lattice lock-script
/// address.
pub const HRP_PREFIX: &str = "nolsa";

/// The first byte of a lock-script-hash address's payload, which names the
/// payload's format.
const VERSION: u8 = 0;

/// A receiving address that names the lock script hash of the UTXOs sent to
/// it, whatever the lock script.
///
/// A sender pays to it as to a receiving address, but takes the lock script
/// hash as given instead of deriving a hash lock from a post-image. Only
/// `neptune-defi` knows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockScriptHashAddress {
    receiver_identifier: BFieldElement,
    encryption_key: Box<lattice::kem::PublicKey>,
    receiver_postimage: Digest,
    lock_script_hash: Digest,
}

/// The fields of a receiving address, by name.
///
/// ponytail: `neptune-wallet` neither exposes the encryption key nor builds
/// an address from parts, so the fields go through serde. This breaks if it
/// renames a field; the tests catch that.
#[derive(Serialize, Deserialize)]
struct AddressFields {
    receiver_identifier: BFieldElement,
    encryption_key: lattice::kem::PublicKey,
    receiver_postimage: Digest,
    lock_postimage: Digest,
}

/// The payload of a lock-script-hash address after its version byte, as
/// bincode serializes it.
#[derive(Serialize, Deserialize)]
struct EncodedFields {
    receiver_identifier: BFieldElement,
    encryption_key: lattice::kem::PublicKey,
    receiver_postimage: Digest,
    lock_script_hash: Digest,
}

/// Why a string is not a lock-script-hash address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressError {
    /// It is not bech32m.
    NotBech32m,

    /// Its human-readable part is not that of a lock-script-hash address on
    /// the network.
    WrongHrp,

    /// Its payload begins with a version byte this wallet does not know.
    UnknownVersion(u8),

    /// Its payload is not the encoding of an address.
    MalformedPayload,
}

impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotBech32m => write!(f, "the address is not bech32m"),
            Self::WrongHrp => write!(
                f,
                "the address is not a lock-script-hash address on this network"
            ),
            Self::UnknownVersion(version) => {
                write!(f, "the address has unknown version {version}")
            }
            Self::MalformedPayload => write!(f, "the address's payload is malformed"),
        }
    }
}

impl std::error::Error for AddressError {}

/// The human-readable part of a lock-script-hash address on `network`.
fn hrp(network: Network) -> String {
    let network = match network {
        Network::Main => 'm',
        Network::Testnet(_) => 't',
        Network::TestnetMock => 'z',
        Network::RegTest => 'r',
        _ => unreachable!("unhandled network variant"),
    };

    format!("{HRP_PREFIX}{network}")
}

impl LockScriptHashAddress {
    /// The address that notifies and identifies the receiver as `address`
    /// does, for UTXOs with the lock script hash `lock_script_hash`.
    pub fn new(address: &GenerationReceivingAddress, lock_script_hash: Digest) -> Self {
        let fields: AddressFields =
            serde_json::from_value(serde_json::to_value(address).unwrap()).unwrap();

        Self {
            receiver_identifier: fields.receiver_identifier,
            encryption_key: Box::new(fields.encryption_key),
            receiver_postimage: fields.receiver_postimage,
            lock_script_hash,
        }
    }

    pub fn lock_script_hash(&self) -> Digest {
        self.lock_script_hash
    }

    /// The hash of the receiver preimage, which a UTXO sent to this address
    /// commits to.
    pub fn receiver_postimage(&self) -> Digest {
        self.receiver_postimage
    }

    /// The announcement that notifies the receiver of a UTXO, encrypted as for
    /// a receiving address.
    pub fn generate_announcement(&self, payload: &UtxoNotificationPayload) -> Announcement {
        // Encryption does not read the hash lock's post-image, so any value
        // stands in for it.
        let fields = AddressFields {
            receiver_identifier: self.receiver_identifier,
            encryption_key: *self.encryption_key,
            receiver_postimage: self.receiver_postimage,
            lock_postimage: Digest::default(),
        };
        let address: GenerationReceivingAddress =
            serde_json::from_value(serde_json::to_value(fields).unwrap()).unwrap();

        address.generate_announcement(payload)
    }

    /// The address's payload: the version byte, then the receiver identifier,
    /// the encryption key, the receiver post-image and the lock script hash,
    /// as bincode serializes them.
    fn payload(&self) -> Vec<u8> {
        let fields = EncodedFields {
            receiver_identifier: self.receiver_identifier,
            encryption_key: *self.encryption_key,
            receiver_postimage: self.receiver_postimage,
            lock_script_hash: self.lock_script_hash,
        };

        [vec![VERSION], bincode::serialize(&fields).unwrap()].concat()
    }

    pub fn to_bech32m(&self, network: Network) -> String {
        bech32::encode(&hrp(network), self.payload().to_base32(), Variant::Bech32m).unwrap()
    }

    /// The address that `encoded` encodes for `network`.
    ///
    /// Every address has exactly one encoding: a string is refused unless
    /// encoding the address it decodes to gives back its payload, which
    /// refuses trailing bytes and field elements that are not reduced.
    pub fn from_bech32m(encoded: &str, network: Network) -> Result<Self, AddressError> {
        let (hrp_found, data, variant) =
            bech32::decode(encoded).map_err(|_| AddressError::NotBech32m)?;
        if variant != Variant::Bech32m {
            return Err(AddressError::NotBech32m);
        }
        if hrp_found != hrp(network) {
            return Err(AddressError::WrongHrp);
        }

        let payload = Vec::<u8>::from_base32(&data).map_err(|_| AddressError::NotBech32m)?;
        let (&version, fields) = payload
            .split_first()
            .ok_or(AddressError::MalformedPayload)?;
        if version != VERSION {
            return Err(AddressError::UnknownVersion(version));
        }

        let fields: EncodedFields =
            bincode::deserialize(fields).map_err(|_| AddressError::MalformedPayload)?;
        let address = Self {
            receiver_identifier: fields.receiver_identifier,
            encryption_key: Box::new(fields.encryption_key),
            receiver_postimage: fields.receiver_postimage,
            lock_script_hash: fields.lock_script_hash,
        };
        if address.payload() != payload {
            return Err(AddressError::MalformedPayload);
        }

        Ok(address)
    }
}

#[cfg(test)]
mod tests {
    use neptune_wallet::address::generation_address::GenerationSpendingKey;
    use sha2::Digest as _;
    use sha2::Sha256;

    use super::*;

    fn address(seed: Digest, lock_script_hash: Digest) -> LockScriptHashAddress {
        LockScriptHashAddress::new(
            &GenerationSpendingKey::derive_from_seed(seed).to_address(),
            lock_script_hash,
        )
    }

    /// The string of `payload` on `network`.
    fn encode(payload: &[u8], network: Network) -> String {
        bech32::encode(&hrp(network), payload.to_base32(), Variant::Bech32m).unwrap()
    }

    #[test]
    fn an_address_survives_encoding() {
        let address = address(rand::random(), rand::random());
        for network in [Network::Main, Network::TestnetMock, Network::RegTest] {
            let encoded = address.to_bech32m(network);
            assert_eq!(
                address,
                LockScriptHashAddress::from_bech32m(&encoded, network).unwrap()
            );
        }
    }

    /// The format does not change unnoticed: the address of a fixed key and
    /// lock script hash encodes to the string with this SHA-256 digest.
    #[test]
    fn the_encoding_of_a_fixed_address_is_fixed() {
        let address = address(Digest::default(), Digest::new(bfe_array![1, 2, 3, 4, 5]));
        let encoded = address.to_bech32m(Network::Main);
        assert!(encoded.starts_with("nolsam1"));
        assert_eq!(
            "7c14dd32a4a321bfb24a5830229dda59c7d4f70c30adb7b58c0b0d6aca58f8d0",
            hex::encode(Sha256::digest(encoded))
        );
    }

    /// The network character agrees with `neptune-wallet`'s.
    #[test]
    fn the_network_character_is_neptune_wallets() {
        let key = GenerationSpendingKey::derive_from_seed(rand::random());
        for network in [Network::Main, Network::TestnetMock, Network::RegTest] {
            let receiving = key.to_address().to_bech32m(network).unwrap();
            let (receiving_hrp, _, _) = bech32::decode(&receiving).unwrap();
            assert_eq!(receiving_hrp.replacen("nolga", HRP_PREFIX, 1), hrp(network));
        }
    }

    #[test]
    fn another_network_or_address_type_is_refused() {
        let key = GenerationSpendingKey::derive_from_seed(rand::random());
        let address = LockScriptHashAddress::new(&key.to_address(), rand::random());
        let encoded = address.to_bech32m(Network::Main);
        assert_eq!(
            Err(AddressError::WrongHrp),
            LockScriptHashAddress::from_bech32m(&encoded, Network::RegTest)
        );

        let receiving = key.to_address().to_bech32m(Network::Main).unwrap();
        assert_eq!(
            Err(AddressError::WrongHrp),
            LockScriptHashAddress::from_bech32m(&receiving, Network::Main)
        );
        assert!(GenerationReceivingAddress::from_bech32m(&encoded, Network::Main).is_err());
    }

    #[test]
    fn bech32_other_than_bech32m_is_refused() {
        let payload = address(rand::random(), rand::random()).payload();
        let encoded =
            bech32::encode(&hrp(Network::Main), payload.to_base32(), Variant::Bech32).unwrap();
        assert_eq!(
            Err(AddressError::NotBech32m),
            LockScriptHashAddress::from_bech32m(&encoded, Network::Main)
        );
    }

    #[test]
    fn another_version_is_refused() {
        let mut payload = address(rand::random(), rand::random()).payload();
        payload[0] = VERSION + 1;
        let encoded = encode(&payload, Network::Main);
        assert_eq!(
            Err(AddressError::UnknownVersion(VERSION + 1)),
            LockScriptHashAddress::from_bech32m(&encoded, Network::Main)
        );
    }

    #[test]
    fn trailing_bytes_are_refused() {
        let payload = address(rand::random(), rand::random()).payload();
        let encoded = encode(&[payload, vec![0]].concat(), Network::Main);
        assert_eq!(
            Err(AddressError::MalformedPayload),
            LockScriptHashAddress::from_bech32m(&encoded, Network::Main)
        );
    }

    #[test]
    fn a_truncated_payload_is_refused() {
        let payload = address(rand::random(), rand::random()).payload();
        let encoded = encode(&payload[..payload.len() - 1], Network::Main);
        assert_eq!(
            Err(AddressError::MalformedPayload),
            LockScriptHashAddress::from_bech32m(&encoded, Network::Main)
        );
    }

    /// The lock script hash's last element is the payload's last eight bytes,
    /// little-endian, as bincode writes a `u64`. Adding `p` to it gives a
    /// payload that decodes to the same address, which is refused.
    #[test]
    fn an_unreduced_field_element_is_refused() {
        let address = address(rand::random(), Digest::new(bfe_array![1, 2, 3, 4, 5]));
        let mut payload = address.payload();
        let end = payload.len();
        assert_eq!(5u64.to_le_bytes(), payload[end - 8..]);

        payload[end - 8..].copy_from_slice(&(5 + BFieldElement::P).to_le_bytes());
        let encoded = encode(&payload, Network::Main);
        assert_eq!(
            Err(AddressError::MalformedPayload),
            LockScriptHashAddress::from_bech32m(&encoded, Network::Main)
        );
    }
}
