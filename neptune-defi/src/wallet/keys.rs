//! The seed manager, and the derivations that give it its entropy.
//!
//! The wallet's seed is a phrase of 18 or of 24 BIP-39 words. An 18-word
//! phrase is `neptune-core`'s: the wallet reads it from `neptune-core`'s
//! `wallet.dat`, its entropy is that wallet's [`WalletEntropy`], and the
//! [`SeedManager`] derives every key from it.
//!
//! A 24-word phrase is BIP-39's, and BIP-32 derives two kinds of secret from
//! it for account `a`, with `C` the coin type [`COIN_TYPE`]. The seed of the
//! ML-DSA-44 signing key at index `i` is the key of the node
//! `m/44'/C'/a'/0'/i'`; only signing keys authorize spending. The viewing
//! entropy is a Tip5 hash of the key of the node `m/44'/C'/a'/1'`, the viewing
//! node, and the seed manager derives from it the keys that receive and
//! recognize UTXOs, which authorize no spending. A hash-lock secret is the key
//! of a node under `m/44'/C'/a'/2'` whose path names a hash function and a
//! purpose, for lock scripts that ask for a preimage under that function. A hardware wallet that holds
//! the phrase hands out the viewing node, and so needs no Tip5.

use std::fmt;
use std::fs;
use std::io::IsTerminal;
use std::io::Write;
use std::path::Path;

use super::signing::MlDsaKey;
use super::signing::PublicKey;
use super::signing::SigningKey;
use crate::standing_swap_order::sso_lock_script::sha3_256;
use aes_gcm::aead::Aead;
use aes_gcm::aead::Payload;
use aes_gcm::Aes256Gcm;
use aes_gcm::KeyInit;
use aes_gcm::Nonce;
use bip39::Language;
use bip39::Mnemonic;
use bip39::Seed;
use hmac::Hmac;
use hmac::Mac;
use k256::elliptic_curve::PrimeField;
use k256::FieldBytes;
use k256::Scalar;
use neptune_primitives::block_height::BlockHeight;
use neptune_wallet::address::elliptic_curve_hybrid::EcHybridKey;
use neptune_wallet::address::elliptic_curve_hybrid::ELLIPTIC_CURVE_HYBRID_ADDRESS_FLAG;
use neptune_wallet::address::generation_address::GenerationSpendingKey;
use neptune_wallet::address::generation_address::GENERATION_FLAG;
use neptune_wallet::address::symmetric_key::SymmetricKey;
use neptune_wallet::address::symmetric_key::SYMMETRIC_KEY_FLAG;
use neptune_wallet::address::viewing_address::ViewingAddressKey;
use neptune_wallet::address::viewing_address::VIEWING_ADDRESS_FLAG;
use neptune_wallet::address::KeyType;
use neptune_wallet::address::SpendingKey;
use neptune_wallet::composer_parameters::ComposerParameters;
use neptune_wallet::fee_notification_policy::FeeNotificationPolicy;
use neptune_wallet::secret_key_material::SecretKeyMaterial;
use neptune_wallet::wallet_entropy::WalletEntropy;
use neptune_wallet::wallet_file::WalletFile;
use neptune_wallet::wallet_file::WalletFileContext;
use sha2::Sha512;
use tasm_lib::prelude::Digest;
use tasm_lib::prelude::Tip5;
use tasm_lib::twenty_first::math::b_field_element::BFieldElement;
use tasm_lib::twenty_first::math::bfield_codec::BFieldCodec;
use zeroize::Zeroize;
use zeroize::ZeroizeOnDrop;
use zeroize::Zeroizing;

/// Neptune's coin type, the second component of the BIP-44 path.
///
/// The SLIP-44 registry assigns it to Neptune, with the symbol NPT. It must
/// never change: every key and secret of a 24-word phrase depends on it, so
/// with another one a restored phrase would not find its coins.
pub const COIN_TYPE: u32 = 1031;

/// The bit that marks a BIP-32 index as hardened.
const HARDENED: u32 = 1 << 31;

/// The number of PBKDF2-HMAC-SHA512 rounds that derive the key file's
/// encryption key from the password.
pub(super) const KEY_FILE_PBKDF2_ROUNDS: u32 = 210_000;

/// The only version of the key file.
const KEY_FILE_VERSION: u8 = 1;

/// The key file's flag for a node in plaintext, which a wallet without a
/// password writes.
const KEY_FILE_PLAINTEXT: u8 = 0;

/// The key file's flag for an encrypted node, which a wallet with a
/// password writes.
const KEY_FILE_ENCRYPTED: u8 = 1;

pub(super) const KEY_FILE_SALT_LEN: usize = 16;
const KEY_FILE_NONCE_LEN: usize = 12;
const KEY_FILE_TAG_LEN: usize = 16;

/// The key file's content byte for the node `m/44'/C'`, which a wallet into
/// which the phrase was typed writes.
const KEY_FILE_COIN_TYPE_NODE: u8 = 0;

/// The key file's content byte for the viewing node of account 0, which a
/// wallet paired with a hardware wallet writes.
const KEY_FILE_VIEWING_NODE: u8 = 1;

/// The flag under which [`SeedManager::account_name`] hashes the entropy. No
/// key type has it.
const ACCOUNT_NAME_FLAG: BFieldElement = BFieldElement::new(u32::MAX as u64);

/// The flag under which [`SeedManager::dapp_key`] hashes the entropy, one for all
/// dapps. No key type has it.
const DAPP_KEY_FLAG: BFieldElement = BFieldElement::new(u32::MAX as u64 - 1);

/// The flag under which [`SeedManager::hash_lock_secret`] hashes the entropy of
/// an 18-word phrase. No key type has it.
const HASH_LOCK_FLAG: BFieldElement = BFieldElement::new(u32::MAX as u64 - 2);

/// The length of a BIP-32 node, its key followed by its chain code.
const NODE_LEN: usize = 64;

/// Why a key, or the material it is derived from, could not be had.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyError {
    /// A typed phrase has 18 words. Such a phrase is `neptune-core`'s, which
    /// the wallet reads from `wallet.dat` only.
    EighteenWords,

    /// A typed phrase has neither 18 nor 24 words.
    WordCount(usize),

    /// A typed phrase has a word that is not in BIP-39's English list, or its
    /// checksum fails.
    InvalidPhrase,

    /// A BIP-32 derivation gave a key that is 0 or not below the order of
    /// secp256k1, which happens with probability below 2^-127.
    InvalidBip32Key,

    /// `neptune-core`'s `wallet.dat` could not be read.
    WalletFile(String),

    /// The key file could not be read or written.
    KeyFileIo(String),

    /// The key file is not one this wallet writes, or it was altered.
    MalformedKeyFile,

    /// The password is not the one the key file was written with.
    WrongPassword,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EighteenWords => write!(
                f,
                "an 18-word phrase is neptune-core's, and this wallet reads it from \
                 neptune-core's wallet.dat; to restore one, run \
                 `neptune-cli import-seed-phrase` before neptune-core's first start"
            ),
            Self::WordCount(count) => {
                write!(f, "a phrase must have 24 words, and this one has {count}")
            }
            Self::InvalidPhrase => write!(
                f,
                "the phrase is not a BIP-39 phrase: a word is not in the English \
                 list, or the checksum fails"
            ),
            Self::InvalidBip32Key => write!(f, "a BIP-32 derivation gave an invalid key"),
            Self::WalletFile(error) => write!(f, "cannot read wallet.dat: {error}"),
            Self::KeyFileIo(error) => write!(f, "cannot access the key file: {error}"),
            Self::MalformedKeyFile => write!(f, "the key file is malformed"),
            Self::WrongPassword => write!(f, "the password does not open the key file"),
        }
    }
}

impl std::error::Error for KeyError {}

/// A 24-word BIP-39 phrase, as the user typed it in.
pub struct Phrase(Mnemonic);

impl fmt::Debug for Phrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Phrase(..)")
    }
}

impl Phrase {
    /// Read a typed phrase, after lowercasing it and joining its words by
    /// single spaces.
    ///
    /// Refuses an 18-word phrase, which the wallet reads from `wallet.dat`
    /// only, and every other length but 24.
    pub fn parse(typed: &str) -> Result<Self, KeyError> {
        let words = Zeroizing::new(
            typed
                .split_whitespace()
                .map(str::to_lowercase)
                .collect::<Vec<_>>(),
        );
        match words.len() {
            18 => return Err(KeyError::EighteenWords),
            24 => {}
            count => return Err(KeyError::WordCount(count)),
        }
        let plain = Zeroizing::new(words.join(" "));
        Mnemonic::from_phrase(&plain, Language::English)
            .map(Self)
            .map_err(|_| KeyError::InvalidPhrase)
    }

    /// The BIP-39 seed under `password`, the empty string for none.
    ///
    /// The phrase and the password enter in NFKD, as BIP-39 requires.
    fn seed(&self, password: &str) -> Seed {
        Seed::new(&self.0, password)
    }

    /// The BIP-32 node `m/44'/C'` under `password`, the empty string for
    /// none.
    pub fn coin_type_node(&self, password: &str) -> Result<CoinTypeNode, KeyError> {
        Bip32Node::master(self.seed(password).as_bytes())?
            .hardened_child(44)?
            .hardened_child(COIN_TYPE)
            .map(CoinTypeNode)
    }
}

/// A BIP-32 extended private key: a secp256k1 secret key and a chain code.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Bip32Node {
    key: [u8; 32],
    chain_code: [u8; 32],
}

impl fmt::Debug for Bip32Node {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Bip32Node(..)")
    }
}

impl Bip32Node {
    /// BIP-32's master node of `seed`.
    fn master(seed: &[u8]) -> Result<Self, KeyError> {
        let i = Zeroizing::new(hmac_sha512(b"Bitcoin seed", &[seed]));
        let (key, chain_code) = i.split_at(32);
        let key = scalar(key)
            .filter(|key| !bool::from(key.is_zero()))
            .ok_or(KeyError::InvalidBip32Key)?;

        Ok(Self {
            key: key.to_bytes().into(),
            chain_code: chain_code.try_into().expect("32 bytes"),
        })
    }

    /// BIP-32's hardened child at `index`, that is, at `index + 2^31`.
    ///
    /// # Panics
    ///
    /// Panics if `index` is not below 2^31.
    fn hardened_child(&self, index: u32) -> Result<Self, KeyError> {
        assert!(index < HARDENED, "a hardened index is below 2^31");
        let i = Zeroizing::new(hmac_sha512(
            &self.chain_code,
            &[&[0], &self.key, &(index | HARDENED).to_be_bytes()],
        ));
        let (offset, chain_code) = i.split_at(32);
        let offset = scalar(offset).ok_or(KeyError::InvalidBip32Key)?;
        let parent = scalar(&self.key).expect("a node's key is below the group order");
        let key = offset + parent;
        if bool::from(key.is_zero()) {
            return Err(KeyError::InvalidBip32Key);
        }

        Ok(Self {
            key: key.to_bytes().into(),
            chain_code: chain_code.try_into().expect("32 bytes"),
        })
    }
}

/// The BIP-32 node `m/44'/C'`, of which every account's nodes are hardened
/// descendants. The key file stores it for a phrase typed in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoinTypeNode(Bip32Node);

/// A hash function under which a lock script commits to a hash-lock secret.
///
/// Its code is a component of the secret's path, so a secret is never used
/// under two hash functions. The codes are assigned in `wallet-design.md`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockHash {
    /// SHA3-256, code 0.
    Sha3_256,
}

impl LockHash {
    pub fn code(self) -> u32 {
        match self {
            Self::Sha3_256 => 0,
        }
    }

    /// The hash function whose code is `code`, if `neptune-defi-wallet`
    /// computes it.
    pub fn from_code(code: u32) -> Option<Self> {
        (code == Self::Sha3_256.code()).then_some(Self::Sha3_256)
    }

    /// The image of `secret` under the hash function.
    pub fn image(self, secret: &[u8; 32]) -> [u8; 32] {
        match self {
            Self::Sha3_256 => sha3_256(secret),
        }
    }
}

/// The path components, below the node `m/44'/C'/a'/2'/h'`, that encode
/// `purpose`: its length in bytes, then its bytes in groups of three, each
/// group read as a big-endian integer and the last group padded with zeros.
/// The length comes first, so distinct strings give distinct components.
///
/// # Panics
///
/// Panics if `purpose` is not shorter than 2^31 bytes.
fn purpose_components(purpose: &str) -> Vec<u32> {
    let bytes = purpose.as_bytes();
    let length = u32::try_from(bytes.len())
        .ok()
        .filter(|&length| length < HARDENED)
        .expect("a purpose is shorter than 2^31 bytes");
    let groups = bytes.chunks(3).map(|group| {
        let mut padded = [0; 4];
        padded[1..=group.len()].copy_from_slice(group);
        u32::from_be_bytes(padded)
    });

    std::iter::once(length).chain(groups).collect()
}

impl CoinTypeNode {
    /// The seed `ξ` of account `account`'s ML-DSA-44 signing key at `index`:
    /// the key of the node `account' / 0' / index'` below this one.
    ///
    /// # Panics
    ///
    /// Panics if `account` or `index` is not below 2^31.
    pub fn signing_seed(&self, account: u32, index: u32) -> Result<Zeroizing<[u8; 32]>, KeyError> {
        self.descendant_key(&[account, 0, index])
    }

    /// Account `account`'s ML-DSA-44 signing key at `index`, generated from
    /// its seed `ξ`.
    ///
    /// # Panics
    ///
    /// Panics if `account` or `index` is not below 2^31.
    pub fn signing_key(&self, account: u32, index: u32) -> Result<SigningKey, KeyError> {
        let seed = self.signing_seed(account, index)?;
        Ok(SigningKey::from_seed(&seed))
    }

    /// Account `account`'s hash-lock secret at `index` for `purpose` under
    /// `hash`: the key of the node `account' / 2' / h' / P / index'` below
    /// this one, where `h` is the hash function's code and `P` the hardened
    /// components that encode `purpose`. A lock script that asks for it holds
    /// a hash of its image under `hash`.
    ///
    /// # Panics
    ///
    /// Panics if `account` or `index` is not below 2^31, or if `purpose` is
    /// not shorter than 2^31 bytes.
    pub fn hash_lock_secret(
        &self,
        account: u32,
        hash: LockHash,
        purpose: &str,
        index: u32,
    ) -> Result<Zeroizing<[u8; 32]>, KeyError> {
        let path = [
            &[account, 2, hash.code()][..],
            &purpose_components(purpose),
            &[index],
        ]
        .concat();

        self.descendant_key(&path)
    }

    /// The key of the node below this one at the hardened indices `path`.
    fn descendant_key(&self, path: &[u32]) -> Result<Zeroizing<[u8; 32]>, KeyError> {
        let mut node = self.0.clone();
        for &index in path {
            node = node.hardened_child(index)?;
        }

        Ok(Zeroizing::new(node.key))
    }

    /// Account `account`'s viewing node, the node `account' / 1'` below this
    /// one.
    ///
    /// # Panics
    ///
    /// Panics if `account` is not below 2^31.
    pub fn viewing_node(&self, account: u32) -> Result<ViewingNode, KeyError> {
        self.0
            .hardened_child(account)?
            .hardened_child(1)
            .map(ViewingNode)
    }
}

/// An account's viewing node, `m/44'/C'/a'/1'`, from which the viewing
/// entropy follows. A hardware wallet hands it out; it authorizes no spending.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ViewingNode(Bip32Node);

impl ViewingNode {
    /// The viewing entropy `Tip5::hash_varlen(l_0, …, l_7)`, where `l_m` is
    /// the little-endian `u32` of bytes `4m` to `4m + 3` of the node's key.
    pub fn viewing_entropy(&self) -> ViewingEntropy {
        let limbs = self
            .0
            .key
            .as_chunks::<4>()
            .0
            .iter()
            .map(|&bytes| BFieldElement::new(u32::from_le_bytes(bytes).into()))
            .collect::<Vec<_>>();

        ViewingEntropy(Tip5::hash_varlen(&limbs))
    }
}

/// The scalar whose big-endian encoding is `bytes`, if it is below the order
/// of secp256k1.
fn scalar(bytes: &[u8]) -> Option<Scalar> {
    Option::from(Scalar::from_repr(*FieldBytes::from_slice(bytes)))
}

/// HMAC-SHA512 under `key` of the concatenation of `parts`.
fn hmac_sha512(key: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    let mut mac =
        <Hmac<Sha512> as Mac>::new_from_slice(key).expect("HMAC takes keys of any length");
    for part in parts {
        mac.update(part);
    }

    mac.finalize().into_bytes().into()
}

/// The viewing entropy of one account of a 24-word phrase, from which the
/// seed manager derives keys that receive and recognize UTXOs.
#[derive(Clone, PartialEq, Eq)]
pub struct ViewingEntropy(Digest);

impl Zeroize for ViewingEntropy {
    fn zeroize(&mut self) {
        self.0 = Digest::default();
    }
}

impl Drop for ViewingEntropy {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for ViewingEntropy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ViewingEntropy(..)")
    }
}

/// The source of the wallet's keys, except its signing keys.
#[derive(Debug)]
pub struct SeedManager {
    entropy: Entropy,
}

#[derive(Debug)]
enum Entropy {
    /// The entropy of an 18-word phrase, `neptune-core`'s.
    Legacy(Zeroizing<SecretKeyMaterial>),

    /// The viewing entropy of an account of a 24-word phrase.
    Viewing(ViewingEntropy),
}

impl SeedManager {
    /// The seed manager of `neptune-core`'s wallet, whose `wallet.dat` is in
    /// `wallet_directory`.
    pub fn from_wallet_dat(wallet_directory: &Path) -> Result<Self, KeyError> {
        let path = WalletFileContext::wallet_secret_path(wallet_directory);
        let wallet_file = WalletFile::read_from_file(&path)
            .map_err(|error| KeyError::WalletFile(format!("{error:#}")))?;

        Ok(Self::legacy(wallet_file.secret_key()))
    }

    /// The seed manager of an 18-word phrase, whose entropy is `secret`.
    pub fn legacy(secret: SecretKeyMaterial) -> Self {
        Self {
            entropy: Entropy::Legacy(Zeroizing::new(secret)),
        }
    }

    /// The seed manager of an account of a 24-word phrase, whose viewing
    /// entropy is `entropy`.
    pub fn viewing(entropy: ViewingEntropy) -> Self {
        Self {
            entropy: Entropy::Viewing(entropy),
        }
    }

    /// The spending key of type `key_type` at `index`, which `neptune-core`
    /// knows, for an 18-word phrase: `neptune-core`'s key of that type and
    /// index, by `WalletEntropy`'s own functions.
    ///
    /// None for an account of a 24-word phrase. Its keys spend only with an
    /// ML-DSA-44 signing key, which the viewing entropy cannot give.
    pub fn spending_key(&self, key_type: KeyType, index: u64) -> Option<SpendingKey> {
        match &self.entropy {
            Entropy::Legacy(secret) => {
                Some(WalletEntropy::new(**secret).nth_spending_key(key_type, index))
            }
            Entropy::Viewing(_) => None,
        }
    }

    /// The parameters with which `neptune-core` composed the block at
    /// `height`, giving the guesser `guesser_fraction` of the reward, for an
    /// 18-word phrase; `neptune-core`'s recovery derives them the same way.
    ///
    /// None for an account of a 24-word phrase, whose keys `neptune-core`
    /// never composes with.
    pub fn composer_parameters(
        &self,
        height: BlockHeight,
        guesser_fraction: f64,
    ) -> Option<ComposerParameters> {
        match &self.entropy {
            Entropy::Legacy(secret) => Some(WalletEntropy::new(**secret).composer_parameters(
                height,
                guesser_fraction,
                FeeNotificationPolicy::OffChain,
                None,
            )),
            Entropy::Viewing(_) => None,
        }
    }

    /// The key seed at `index` of a key type of the defi wallet's own, one
    /// that `neptune-core` does not know, with flag `flag`.
    ///
    /// It is `H(e ‖ flag ‖ index)`, the formula of receiving-address and
    /// symmetric keys, with `H` Tip5's variable-length hash and `e` the encoding of the
    /// entropy. The flag must differ from those of the key types
    /// `neptune-core` knows.
    pub fn key_seed(&self, flag: BFieldElement, index: u64) -> Digest {
        key_seed(&self.encoding(), flag, index)
    }

    /// The key at `index` of the dapp named `dapp`, from which the dapp derives
    /// what is its own. It authorizes no spending of the account's UTXOs.
    ///
    /// It is `H(e ‖ flag ‖ P ‖ index)`, with `H` and `e` as in
    /// [`Self::key_seed`] and `P` the components that encode the name, whose
    /// length comes first. So distinct names or indices give distinct inputs.
    ///
    /// # Panics
    ///
    /// Panics if `dapp` is not shorter than 2^31 bytes.
    pub fn dapp_key(&self, dapp: &str, index: u32) -> Digest {
        let components = [&purpose_components(dapp)[..], &[index]].concat();
        self.hash_components(DAPP_KEY_FLAG, &components)
    }

    /// The hash-lock secret at `index` for `purpose` under `hash`, for an
    /// 18-word phrase: the first four elements of `H(e ‖ flag ‖ h ‖ P ‖ index)`,
    /// each as eight little-endian bytes, where `h` is the hash function's code
    /// and `P` the components that encode `purpose`.
    ///
    /// None for an account of a 24-word phrase, whose hash-lock secrets the
    /// viewing entropy cannot give. [`CoinTypeNode::hash_lock_secret`] does.
    ///
    /// # Panics
    ///
    /// Panics if `purpose` is not shorter than 2^31 bytes.
    pub fn hash_lock_secret(
        &self,
        hash: LockHash,
        purpose: &str,
        index: u32,
    ) -> Option<Zeroizing<[u8; 32]>> {
        if matches!(self.entropy, Entropy::Viewing(_)) {
            return None;
        }
        let components = [&[hash.code()], &purpose_components(purpose)[..], &[index]].concat();
        let elements = self.hash_components(HASH_LOCK_FLAG, &components).values();

        let mut secret = Zeroizing::new([0; 32]);
        for (bytes, element) in secret.as_chunks_mut::<8>().0.iter_mut().zip(elements) {
            *bytes = element.value().to_le_bytes();
        }
        Some(secret)
    }

    /// `H(e ‖ flag ‖ components)`.
    fn hash_components(&self, flag: BFieldElement, components: &[u32]) -> Digest {
        let components = components.iter().map(|&component| component.into());
        let mut input = self.encoding();
        input.push(flag);
        input.extend(components.map(|component: u64| BFieldElement::new(component)));
        Tip5::hash_varlen(&input)
    }

    /// A name for the account in file names, the same at every start. It is a
    /// hash of the entropy that no key is derived from, so it reveals no key
    /// and cannot be linked to the account's UTXOs.
    pub fn account_name(&self) -> String {
        let hash = self.key_seed(ACCOUNT_NAME_FLAG, 0);
        hash.to_hex()[..16].to_owned()
    }

    /// The ML-DSA variant of the key of type `key_type` at `index`, whose lock
    /// script asks for a signature under `public_key`: the key that
    /// `WalletEntropy`'s formulas derive from the entropy, with the ML-DSA-44
    /// lock script in place of its own.
    ///
    /// For a 24-word phrase, `public_key` is that of the signing key at
    /// `index`, which a hardware wallet hands out.
    ///
    /// # Panics
    ///
    /// Panics if `key_type` is neither a receiving-address nor a
    /// viewing-address key, the two types that have an ML-DSA variant.
    pub fn ml_dsa_key(&self, key_type: KeyType, index: u64, public_key: &PublicKey) -> MlDsaKey {
        assert!(
            matches!(key_type, KeyType::Generation | KeyType::ViewingAddress),
            "a {key_type:?} key has no ML-DSA variant"
        );

        MlDsaKey::new(known_key(&self.encoding(), key_type, index), public_key)
    }

    /// The encoding of the entropy, from which the formulas derive keys.
    fn encoding(&self) -> Vec<BFieldElement> {
        match &self.entropy {
            Entropy::Legacy(secret) => secret.0.encode(),
            Entropy::Viewing(entropy) => entropy.0.encode(),
        }
    }
}

/// `H(encode(m) ‖ flag ‖ index)` with the master key `m = H(e ‖ flag)`, the
/// key seed of an elliptic-curve hybrid or a viewing key.
fn key_seed_via_master(entropy: &[BFieldElement], flag: BFieldElement, index: u64) -> Digest {
    let master = Tip5::hash_varlen(&[entropy, &[flag]].concat());
    key_seed(&master.encode(), flag, index)
}

/// The key of type `key_type` at `index`, which `neptune-core` knows, derived
/// from the entropy encoded as `entropy` by `WalletEntropy`'s formulas.
///
/// # Panics
///
/// Panics if `neptune-core` does not know `key_type`.
fn known_key(entropy: &[BFieldElement], key_type: KeyType, index: u64) -> SpendingKey {
    match key_type {
        KeyType::Generation => {
            GenerationSpendingKey::derive_from_seed(key_seed(entropy, GENERATION_FLAG, index))
                .into()
        }
        KeyType::Symmetric => {
            SymmetricKey::from_seed(key_seed(entropy, SYMMETRIC_KEY_FLAG, index)).into()
        }
        KeyType::EcHybrid => EcHybridKey::from_seed(key_seed_via_master(
            entropy,
            ELLIPTIC_CURVE_HYBRID_ADDRESS_FLAG,
            index,
        ))
        .into(),
        KeyType::ViewingAddress => {
            ViewingAddressKey::from_seed(key_seed_via_master(entropy, VIEWING_ADDRESS_FLAG, index))
                .into()
        }
        other => panic!("the seed manager has no formula for key type {other:?}"),
    }
}

/// `H(e ‖ flag ‖ index)`, the key seed of a receiving-address or a symmetric
/// key.
fn key_seed(entropy: &[BFieldElement], flag: BFieldElement, index: u64) -> Digest {
    Tip5::hash_varlen(&[entropy, &[flag, BFieldElement::new(index)]].concat())
}

/// The node a key file holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoredNode {
    /// The node `m/44'/C'`, for a phrase typed in.
    CoinType(CoinTypeNode),

    /// The viewing node of account 0, for a hardware wallet.
    Viewing(ViewingNode),
}

impl StoredNode {
    fn content_byte(&self) -> u8 {
        match self {
            Self::CoinType(_) => KEY_FILE_COIN_TYPE_NODE,
            Self::Viewing(_) => KEY_FILE_VIEWING_NODE,
        }
    }

    fn node(&self) -> &Bip32Node {
        match self {
            Self::CoinType(CoinTypeNode(node)) | Self::Viewing(ViewingNode(node)) => node,
        }
    }

    /// The key that encrypts the wallet's state files: the first 32 bytes of
    /// HMAC-SHA512, under the node's key, of the label `neptune-defi wallet
    /// state`.
    ///
    /// BIP-32 keys its HMAC with chain codes, never with a node's key, so
    /// this key is unrelated to every key derived from the node.
    pub fn state_key(&self) -> StateKey {
        let mac = Zeroizing::new(hmac_sha512(&self.node().key, &[STATE_KEY_LABEL]));
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&mac[..32]);
        StateKey(key)
    }
}

/// What the state key is derived from, besides the stored node.
const STATE_KEY_LABEL: &[u8] = b"neptune-defi wallet state";

/// The key that encrypts the wallet's state files when the key file is
/// encrypted, so that they reveal no more than the key file does.
pub struct StateKey(Zeroizing<[u8; 32]>);

impl StateKey {
    pub(crate) fn cipher(&self) -> Aes256Gcm {
        Aes256Gcm::new_from_slice(self.0.as_ref()).expect("AES-256 takes 32-byte keys")
    }
}

impl fmt::Debug for StateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StateKey(..)")
    }
}

/// The key file's bytes for `stored` under `password`, the empty string for
/// none, with `salt` and `nonce` used only if there is a password.
///
/// The bytes are a version byte, 1, a flag byte and a content byte, 0 for the
/// node `m/44'/C'` and 1 for a viewing node. If there is no password, the
/// flag is 0, and the node's key and chain code follow in plaintext. Otherwise
/// the flag is 1, and the salt, the nonce, and the AES-256-GCM encryption of
/// the key and chain code follow, with its tag, under the key that
/// PBKDF2-HMAC-SHA512 derives from the password and the salt, and with the
/// version, flag, content and salt bytes as associated data.
fn encode_key_file(
    stored: &StoredNode,
    password: &str,
    salt: [u8; KEY_FILE_SALT_LEN],
    nonce: [u8; KEY_FILE_NONCE_LEN],
) -> Zeroizing<Vec<u8>> {
    let node = stored.node();
    let mut node_bytes = Zeroizing::new(Vec::with_capacity(NODE_LEN));
    node_bytes.extend_from_slice(&node.key);
    node_bytes.extend_from_slice(&node.chain_code);
    if password.is_empty() {
        let mut bytes = Zeroizing::new(vec![
            KEY_FILE_VERSION,
            KEY_FILE_PLAINTEXT,
            stored.content_byte(),
        ]);
        bytes.extend_from_slice(&node_bytes);
        return bytes;
    }

    let mut bytes = vec![KEY_FILE_VERSION, KEY_FILE_ENCRYPTED, stored.content_byte()];
    bytes.extend_from_slice(&salt);
    let ciphertext = key_file_cipher(password, &salt)
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &node_bytes,
                aad: &bytes,
            },
        )
        .expect("AES-GCM encrypts a 64-byte message");
    bytes.extend_from_slice(&nonce);
    bytes.extend_from_slice(&ciphertext);

    Zeroizing::new(bytes)
}

/// The node in the key file whose bytes are `bytes`, under `password`, the
/// empty string for none.
///
/// Refuses a password that is not the one the file was written with,
/// including a password for a file written without one, so that a mistyped
/// password never opens other accounts.
fn decode_key_file(bytes: &[u8], password: &str) -> Result<StoredNode, KeyError> {
    const HEADER_LEN: usize = 3;
    const ENCRYPTED_LEN: usize =
        HEADER_LEN + KEY_FILE_SALT_LEN + KEY_FILE_NONCE_LEN + NODE_LEN + KEY_FILE_TAG_LEN;

    let content = match bytes {
        [KEY_FILE_VERSION, _, content @ (KEY_FILE_COIN_TYPE_NODE | KEY_FILE_VIEWING_NODE), ..] => {
            *content
        }
        _ => return Err(KeyError::MalformedKeyFile),
    };
    let node_bytes = match bytes[1] {
        KEY_FILE_PLAINTEXT if bytes.len() == HEADER_LEN + NODE_LEN => {
            if !password.is_empty() {
                return Err(KeyError::WrongPassword);
            }
            Zeroizing::new(bytes[HEADER_LEN..].to_vec())
        }
        KEY_FILE_ENCRYPTED if bytes.len() == ENCRYPTED_LEN => {
            let (header, rest) = bytes.split_at(HEADER_LEN + KEY_FILE_SALT_LEN);
            let (nonce, ciphertext) = rest.split_at(KEY_FILE_NONCE_LEN);
            let salt = &header[HEADER_LEN..];
            Zeroizing::new(
                key_file_cipher(password, salt)
                    .decrypt(
                        Nonce::from_slice(nonce),
                        Payload {
                            msg: ciphertext,
                            aad: header,
                        },
                    )
                    .map_err(|_| KeyError::WrongPassword)?,
            )
        }
        _ => return Err(KeyError::MalformedKeyFile),
    };

    let (key, chain_code) = node_bytes.split_at(32);
    scalar(key)
        .filter(|key| !bool::from(key.is_zero()))
        .ok_or(KeyError::MalformedKeyFile)?;
    let node = Bip32Node {
        key: key.try_into().expect("32 bytes"),
        chain_code: chain_code.try_into().expect("32 bytes"),
    };

    Ok(match content {
        KEY_FILE_COIN_TYPE_NODE => StoredNode::CoinType(CoinTypeNode(node)),
        _ => StoredNode::Viewing(ViewingNode(node)),
    })
}

/// The key that PBKDF2-HMAC-SHA512 derives from `password` and `salt`.
pub(super) fn password_key(password: &str, salt: &[u8], rounds: u32) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2::pbkdf2::<Hmac<Sha512>>(password.as_bytes(), salt, rounds, key.as_mut());
    key
}

fn key_file_cipher(password: &str, salt: &[u8]) -> Aes256Gcm {
    let key = password_key(password, salt, KEY_FILE_PBKDF2_ROUNDS);
    Aes256Gcm::new_from_slice(key.as_ref()).expect("AES-256 takes 32-byte keys")
}

/// The salt in the encrypted key file at `path`.
pub(super) fn key_file_salt(path: &Path) -> Result<[u8; KEY_FILE_SALT_LEN], KeyError> {
    let bytes = fs::read(path).map_err(|error| KeyError::KeyFileIo(error.to_string()))?;
    match bytes.as_slice() {
        [KEY_FILE_VERSION, KEY_FILE_ENCRYPTED, _, rest @ ..] => rest.first_chunk().copied(),
        _ => None,
    }
    .ok_or(KeyError::MalformedKeyFile)
}

/// Ask for a secret, without showing it if it is typed into a terminal. If the
/// standard input is not a terminal, the secret is its next line.
pub fn ask(prompt: &str) -> std::io::Result<Zeroizing<String>> {
    if std::io::stdin().is_terminal() {
        return rpassword::prompt_password(prompt).map(Zeroizing::new);
    }
    let mut line = Zeroizing::new(String::new());
    std::io::stdin().read_line(&mut line)?;
    let secret = line.trim_end_matches(['\r', '\n']);
    Ok(Zeroizing::new(secret.to_owned()))
}

/// Write the key file at `path`, holding `stored` under `password`, the
/// empty string for none. Refuses to overwrite a file. On Unix, only the user
/// may read or write the file.
pub fn write_key_file(path: &Path, stored: &StoredNode, password: &str) -> Result<(), KeyError> {
    let bytes = encode_key_file(stored, password, rand::random(), rand::random());
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .and_then(|mut file| file.write_all(&bytes))
        .map_err(|error| KeyError::KeyFileIo(error.to_string()))
}

/// The node in the key file at `path`, under `password`, the empty string
/// for none.
pub fn read_key_file(path: &Path, password: &str) -> Result<StoredNode, KeyError> {
    let bytes =
        Zeroizing::new(fs::read(path).map_err(|error| KeyError::KeyFileIo(error.to_string()))?);
    decode_key_file(&bytes, password)
}

#[cfg(test)]
mod tests {
    use neptune_wallet::wallet_file::WalletFile;
    use proptest::prelude::*;
    use proptest_arbitrary_interop::arb;
    use sha2::Digest as _;
    use sha2::Sha256;
    use tasm_lib::twenty_first::math::x_field_element::XFieldElement;
    use test_strategy::proptest;

    use super::*;

    /// The key types `neptune-core` knows.
    const KNOWN_KEY_TYPES: [KeyType; 4] = [
        KeyType::Generation,
        KeyType::Symmetric,
        KeyType::EcHybrid,
        KeyType::ViewingAddress,
    ];

    /// The 24-word phrase of 256 zero bits of entropy.
    const ZERO_PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon \
        abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
        abandon abandon abandon abandon abandon art";

    fn secret_key_material(limbs: [u64; 3]) -> SecretKeyMaterial {
        SecretKeyMaterial(XFieldElement::new(limbs.map(BFieldElement::new)))
    }

    fn coin_type_node(password: &str) -> CoinTypeNode {
        Phrase::parse(ZERO_PHRASE)
            .unwrap()
            .coin_type_node(password)
            .unwrap()
    }

    fn account(password: &str, account: u32) -> SeedManager {
        let entropy = coin_type_node(password)
            .viewing_node(account)
            .unwrap()
            .viewing_entropy();
        SeedManager::viewing(entropy)
    }

    /// An account keeps its name, so that its state file is found again, and
    /// another account has another one, so that it never reads that file.
    #[test]
    fn an_account_has_a_name_of_its_own() {
        let names = [
            SeedManager::legacy(secret_key_material([1, 2, 3])).account_name(),
            SeedManager::legacy(secret_key_material([1, 2, 4])).account_name(),
            account("", 0).account_name(),
            account("", 1).account_name(),
            account("password", 0).account_name(),
        ];
        assert_eq!(names[2], account("", 0).account_name());
        let distinct: std::collections::HashSet<_> = names.iter().collect();
        assert_eq!(names.len(), distinct.len());
    }

    /// The bytes that the Base58Check string `encoded` encodes, after
    /// checking its checksum.
    fn base58check(encoded: &str) -> Vec<u8> {
        const ALPHABET: &str = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        let mut bytes: Vec<u8> = vec![];
        for character in encoded.chars() {
            let mut carry = ALPHABET.find(character).unwrap() as u32;
            for byte in bytes.iter_mut().rev() {
                carry += u32::from(*byte) * 58;
                *byte = carry as u8;
                carry >>= 8;
            }
            while carry > 0 {
                bytes.insert(0, carry as u8);
                carry >>= 8;
            }
        }
        let leading_zeros = encoded.chars().take_while(|&c| c == '1').count();
        let mut bytes = [vec![0; leading_zeros], bytes].concat();
        let checksum = bytes.split_off(bytes.len() - 4);
        assert_eq!(checksum, Sha256::digest(Sha256::digest(&bytes))[..4]);
        bytes
    }

    /// The node that BIP-32's extended private key `xprv` serializes.
    fn node_of_xprv(xprv: &str) -> Bip32Node {
        let bytes = base58check(xprv);
        assert_eq!(78, bytes.len());
        assert_eq!(
            0, bytes[45],
            "a private key is serialized after a zero byte"
        );
        Bip32Node {
            chain_code: bytes[13..45].try_into().unwrap(),
            key: bytes[46..78].try_into().unwrap(),
        }
    }

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    /// BIP-32's test vectors 1 and 4, for the chains of hardened children
    /// they list. Vector 4 checks that leading zero bytes of a key are kept.
    #[test]
    fn hardened_derivation_matches_bip32_test_vectors() {
        let vector_1 = Bip32Node::master(&hex("000102030405060708090a0b0c0d0e0f")).unwrap();
        assert_eq!(
            node_of_xprv(
                "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"
            ),
            vector_1
        );
        assert_eq!(
            node_of_xprv(
                "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7"
            ),
            vector_1.hardened_child(0).unwrap()
        );

        let vector_4 = Bip32Node::master(&hex(
            "3ddd5602285899a946114506157c7997e5444528f3003f6134712147db19b678",
        ))
        .unwrap();
        assert_eq!(
            node_of_xprv(
                "xprv9s21ZrQH143K48vGoLGRPxgo2JNkJ3J3fqkirQC2zVdk5Dgd5w14S7fRDyHH4dWNHUgkvsvNDCkvAwcSHNAQwhwgNMgZhLtQC63zxwhQmRv"
            ),
            vector_4
        );
        assert_eq!(
            node_of_xprv(
                "xprv9vB7xEWwNp9kh1wQRfCCQMnZUEG21LpbR9NPCNN1dwhiZkjjeGRnaALmPXCX7SgjFTiCTT6bXes17boXtjq3xLpcDjzEuGLQBM5ohqkao9G"
            ),
            vector_4.hardened_child(0).unwrap()
        );
        assert_eq!(
            node_of_xprv(
                "xprv9xJocDuwtYCMNAo3Zw76WENQeAS6WGXQ55RCy7tDJ8oALr4FWkuVoHJeHVAcAqiZLE7Je3vZJHxspZdFHfnBEjHqU5hG1Jaj32dVoS6XLT1"
            ),
            vector_4.hardened_child(0).unwrap().hardened_child(1).unwrap()
        );
    }

    /// For an 18-word phrase, read from `wallet.dat`, every key of a type
    /// `neptune-core` knows is `WalletEntropy`'s key of that type and index.
    /// The formulas, given the encoding of the `SecretKeyMaterial`, give the
    /// same keys, so they are `WalletEntropy`'s formulas.
    #[proptest(cases = 4)]
    fn eighteen_words_give_neptune_cores_keys(
        #[strategy(arb())] limbs: [u64; 3],
        #[strategy(0u64..1 << 20)] index: u64,
    ) {
        let secret = secret_key_material(limbs);
        let directory = std::env::temp_dir().join(format!(
            "neptune-defi-keys-tests-{}-{}",
            std::process::id(),
            limbs[0]
        ));
        fs::create_dir_all(&directory).unwrap();
        let wallet_dat = WalletFileContext::wallet_secret_path(&directory);
        WalletFile::new(secret).save_to_disk(&wallet_dat).unwrap();
        let seed_manager = SeedManager::from_wallet_dat(&directory).unwrap();
        fs::remove_dir_all(&directory).unwrap();

        let wallet_entropy = WalletEntropy::new(secret);
        for key_type in KNOWN_KEY_TYPES {
            for index in [0, 1, index] {
                let key = wallet_entropy.nth_spending_key(key_type, index);
                prop_assert_eq!(
                    Some(key.clone()),
                    seed_manager.spending_key(key_type, index)
                );
                prop_assert_eq!(&key, &known_key(&secret.0.encode(), key_type, index));
            }
        }
    }

    /// Distinct accounts give distinct viewing entropies, signing seeds and
    /// hash-lock secrets, and so do distinct passwords of one 24-word
    /// phrase; distinct indices give distinct signing seeds and hash-lock
    /// secrets. The viewing entropy gives no spending key.
    #[test]
    fn accounts_passwords_and_indices_give_distinct_secrets() {
        let mut viewing = vec![];
        let mut signing = vec![];
        for (password, account) in [("", 0), ("", 1), ("password", 0)] {
            let node = coin_type_node(password);
            viewing.push(node.viewing_node(account).unwrap().viewing_entropy());
            for index in 0..3 {
                signing.push(node.signing_seed(account, index).unwrap());
                signing.push(
                    node.hash_lock_secret(account, LockHash::Sha3_256, "sofun", index)
                        .unwrap(),
                );
            }
        }
        for (i, entropy) in viewing.iter().enumerate() {
            assert!(!viewing[i + 1..].contains(entropy));
        }
        for (i, seed) in signing.iter().enumerate() {
            assert!(!signing[i + 1..].contains(seed));
        }

        for key_type in KNOWN_KEY_TYPES {
            assert_eq!(None, account("", 0).spending_key(key_type, 0));
        }
    }

    /// A purpose is encoded injectively, and distinct purposes give distinct
    /// hash-lock secrets, also where zero padding would make their bytes
    /// agree.
    #[test]
    fn distinct_purposes_give_distinct_hash_lock_secrets() {
        assert_eq!(vec![5, 0x736f66, 0x756e00], purpose_components("sofun"));
        assert_eq!(vec![0], purpose_components(""));

        let purposes = ["", "\0", "a", "a\0", "a\0\0", "a\0\0\0", "sofun", "sofun2"];
        let node = coin_type_node("");
        let secrets = purposes
            .iter()
            .map(|purpose| {
                node.hash_lock_secret(0, LockHash::Sha3_256, purpose, 0)
                    .unwrap()
            })
            .collect::<Vec<_>>();
        for (i, secret) in secrets.iter().enumerate() {
            assert!(!secrets[i + 1..].contains(secret));
        }
    }

    /// A dapp's keys and hash-lock secrets differ from those of every other
    /// dapp, account and index, and from each other, for either phrase length.
    #[test]
    fn dapps_accounts_and_indices_give_distinct_dapp_secrets() {
        let node = coin_type_node("");
        let mut keys = vec![];
        let mut secrets = vec![];
        for dapp in ["a", "a\0", "sofun", "sofun2"] {
            for index in [0, 1, (1 << 31) - 1] {
                for limbs in [[1, 2, 3], [1, 2, 4]] {
                    let seed_manager = SeedManager::legacy(secret_key_material(limbs));
                    keys.push(seed_manager.dapp_key(dapp, index));
                    let secret = seed_manager.hash_lock_secret(LockHash::Sha3_256, dapp, index);
                    secrets.push(secret.unwrap());
                }
                for number in [0, 1] {
                    let seed_manager = account("", number);
                    keys.push(seed_manager.dapp_key(dapp, index));
                    let secret = seed_manager.hash_lock_secret(LockHash::Sha3_256, dapp, index);
                    assert_eq!(None, secret, "the viewing entropy gives no secret");
                    let secret = node.hash_lock_secret(number, LockHash::Sha3_256, dapp, index);
                    secrets.push(secret.unwrap());
                }
            }
        }
        let as_bytes = |key: &Digest| {
            let mut bytes = [0; 32];
            for (bytes, element) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(key.values()) {
                *bytes = element.value().to_le_bytes();
            }
            Zeroizing::new(bytes)
        };
        secrets.extend(keys.iter().map(as_bytes));
        for (i, secret) in secrets.iter().enumerate() {
            assert!(!secrets[i + 1..].contains(secret));
        }
    }

    /// The secrets of a dapp are frozen: coins are locked under them. The
    /// hash-lock secret of the 24-word phrase and both images were computed with
    /// Python's `hmac` and `hashlib`.
    #[test]
    fn dapp_secrets_equal_fixed_vectors() {
        let hash = LockHash::Sha3_256;
        let legacy = SeedManager::legacy(secret_key_material([1, 2, 3]));
        assert_eq!(
            "8e3939d3d6579239a2ae016ea36daaf3182d27cec334a75457796d19442bca48b51b11ffc278dca5",
            legacy.dapp_key("sofun", 7).to_hex()
        );
        assert_eq!(
            "c9aad07104a311784755879452854689b0604470c9ea13c773351fb3a0bc97952890e1332c50a1b4",
            account("", 1).dapp_key("sofun", 7).to_hex()
        );

        let secret = legacy.hash_lock_secret(hash, "sofun", 7).unwrap();
        assert_eq!(
            hex("776cf0fbaa518478d3fc6364385540c21f94b5157bec4bb428fce84715f9cd28"),
            *secret
        );
        assert_eq!(
            hex("eb229565634d4e3666415f284d33a924668587d8cd25c7b165814f5697a9b6d4"),
            hash.image(&secret)
        );

        let secret = coin_type_node("").hash_lock_secret(1, hash, "sofun", 7);
        let secret = secret.unwrap();
        assert_eq!(
            hex("bde4ce0382d8ac8bd7d379e2934510d7dc789950b0dc75b776ea4ccca0fc1059"),
            *secret
        );
        assert_eq!(
            hex("763e1759a864ac1b4379de318f6600fef8923885ff12bbd7eb457906bf6d6bcb"),
            hash.image(&secret)
        );
    }

    /// A key type of the defi wallet's own gives key seeds distinct from
    /// those of every type `neptune-core` knows, for either phrase length.
    #[test]
    fn own_key_types_give_distinct_key_seeds() {
        let own_flag = BFieldElement::new(1_000_003);
        for seed_manager in [
            SeedManager::legacy(secret_key_material([1, 2, 3])),
            account("", 0),
        ] {
            let entropy = seed_manager.encoding();
            let known_seeds = (0..4)
                .flat_map(|index| {
                    [
                        key_seed(&entropy, GENERATION_FLAG, index),
                        key_seed(&entropy, SYMMETRIC_KEY_FLAG, index),
                        key_seed_via_master(&entropy, ELLIPTIC_CURVE_HYBRID_ADDRESS_FLAG, index),
                        key_seed_via_master(&entropy, VIEWING_ADDRESS_FLAG, index),
                    ]
                })
                .collect::<Vec<_>>();
            for index in 0..4 {
                assert!(!known_seeds.contains(&seed_manager.key_seed(own_flag, index)));
            }
        }
    }

    /// A password gives BIP-39's seed for its NFKD form, and a phrase typed
    /// with capitals or extra spaces gives the seed of the phrase written
    /// plainly.
    #[test]
    fn phrase_and_password_are_normalized() {
        let phrase = Phrase::parse(ZERO_PHRASE).unwrap();
        let composed = "p\u{e4}ssword";
        let decomposed = "pa\u{308}ssword";
        assert_eq!(
            phrase.seed(composed).as_bytes(),
            phrase.seed(decomposed).as_bytes()
        );
        assert_ne!(
            phrase.seed(composed).as_bytes(),
            phrase.seed("password").as_bytes()
        );

        let untidy = format!(
            "  {}\t",
            ZERO_PHRASE
                .to_uppercase()
                .split(' ')
                .collect::<Vec<_>>()
                .join("   ")
        );
        assert_eq!(
            phrase.seed("").as_bytes(),
            Phrase::parse(&untidy).unwrap().seed("").as_bytes()
        );
    }

    /// A typed 18-word phrase is refused with a message naming
    /// `import-seed-phrase`, and so is every length but 24.
    #[test]
    fn only_24_words_may_be_typed_in() {
        let eighteen_words = secret_key_material([1, 2, 3]).to_phrase().join(" ");
        let refusal = Phrase::parse(&eighteen_words).err().unwrap();
        assert_eq!(KeyError::EighteenWords, refusal);
        assert!(refusal.to_string().contains("import-seed-phrase"));

        let words = ZERO_PHRASE.split_whitespace().collect::<Vec<_>>();
        for count in (0..30).filter(|&count| count != 18 && count != 24) {
            let typed = words
                .iter()
                .cycle()
                .take(count)
                .copied()
                .collect::<Vec<_>>();
            assert_eq!(
                KeyError::WordCount(count),
                Phrase::parse(&typed.join(" ")).err().unwrap()
            );
        }

        let bad_checksum = ZERO_PHRASE.replace("art", "abandon");
        assert_eq!(
            KeyError::InvalidPhrase,
            Phrase::parse(&bad_checksum).err().unwrap()
        );
    }

    /// The key file, holding either node, without a password gives the
    /// phrase's secrets and refuses any password; with one, it gives them
    /// under that password and refuses any other. A file whose version or
    /// flag was altered is refused, and so is an encrypted one whose content
    /// byte or salt was altered.
    #[test]
    fn key_file_gives_the_phrases_secrets() {
        for password in ["", "password"] {
            let node = coin_type_node(password);
            for stored in [
                StoredNode::CoinType(node.clone()),
                StoredNode::Viewing(node.viewing_node(0).unwrap()),
            ] {
                let bytes = encode_key_file(&stored, password, [7; 16], [9; 12]);
                let decoded = decode_key_file(&bytes, password).unwrap();
                match &decoded {
                    StoredNode::CoinType(read) => {
                        for account in [0, 1] {
                            assert_eq!(node.viewing_node(account), read.viewing_node(account));
                            assert_eq!(
                                node.signing_seed(account, 1),
                                read.signing_seed(account, 1)
                            );
                            assert_eq!(
                                node.hash_lock_secret(account, LockHash::Sha3_256, "sofun", 1),
                                read.hash_lock_secret(account, LockHash::Sha3_256, "sofun", 1)
                            );
                        }
                    }
                    StoredNode::Viewing(read) => assert_eq!(
                        node.viewing_node(0).unwrap().viewing_entropy(),
                        read.viewing_entropy()
                    ),
                }
                assert_eq!(stored, decoded);

                for wrong in ["", "password", "Password"] {
                    if wrong != password {
                        assert_eq!(
                            KeyError::WrongPassword,
                            decode_key_file(&bytes, wrong).unwrap_err()
                        );
                    }
                }
                for (position, value) in [(0, 2), (1, bytes[1] ^ 1)] {
                    let mut altered = bytes.to_vec();
                    altered[position] = value;
                    assert_eq!(
                        KeyError::MalformedKeyFile,
                        decode_key_file(&altered, password).unwrap_err()
                    );
                }
                if !password.is_empty() {
                    for position in [2, 3] {
                        let mut altered = bytes.to_vec();
                        altered[position] ^= 1;
                        assert_eq!(
                            KeyError::WrongPassword,
                            decode_key_file(&altered, password).unwrap_err()
                        );
                    }
                }
            }
        }
    }

    /// The key file is written once, read back as written, and on Unix is
    /// readable by the user only.
    #[test]
    fn key_file_is_written_once_and_read_back() {
        let directory =
            std::env::temp_dir().join(format!("neptune-defi-key-file-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("keys");
        let _ = fs::remove_file(&path);

        let node = StoredNode::CoinType(coin_type_node("password"));
        write_key_file(&path, &node, "password").unwrap();
        assert!(matches!(
            write_key_file(&path, &node, "password"),
            Err(KeyError::KeyFileIo(_))
        ));
        assert_eq!(node, read_key_file(&path, "password").unwrap());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(0o600, mode & 0o777);
        }

        fs::remove_dir_all(&directory).unwrap();
    }
}
