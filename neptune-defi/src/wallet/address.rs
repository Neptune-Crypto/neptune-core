//! The lock-script-hash address: a receiving address that names the lock
//! script hash of the UTXOs sent to it, in place of the post-image from which
//! a receiving address derives a hash lock.

use neptune_consensus::transaction::announcement::Announcement;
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
}
