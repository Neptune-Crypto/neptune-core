//! Signing keys: ML-DSA-44 key pairs of FIPS 204, generated from a seed `ξ`,
//! which sign transaction kernels, and the lock script that asks for their
//! signatures.

use std::collections::HashMap;
use std::fmt;

use fips204::ml_dsa_44;
use fips204::traits::KeyGen;
use fips204::traits::SerDes;
use fips204::traits::Signer;
use neptune_consensus::transaction::lock_script::LockScript;
use neptune_consensus::transaction::lock_script::LockScriptAndWitness;
use neptune_wallet::address::ReceivingAddress;
use neptune_wallet::address::SpendingKey;
use tasm_lib::hashing::keccak::tables::insert_tables;
use tasm_lib::ml_dsa::helper::ExpandedPublicKey;
use tasm_lib::ml_dsa::helper::SignatureWitness;
use tasm_lib::ml_dsa::verify::insert_high_bits_table;
use tasm_lib::ml_dsa::verify::MlDsa44Verify;
use tasm_lib::ml_dsa::PUBLIC_KEY_LEN;
use tasm_lib::ml_dsa::SIGNATURE_LEN;
use tasm_lib::prelude::Digest;
use tasm_lib::prelude::Library;
use tasm_lib::triton_vm::prelude::*;

use super::address::LockScriptHashAddress;

/// The number of bytes of a signed message: a kernel MAST hash, five
/// base-field elements of eight bytes each.
const MESSAGE_LEN: usize = Digest::LEN * 8;

/// The message a signing key signs for the kernel whose MAST hash is
/// `kernel_mast_hash`: its elements in order, each as eight little-endian
/// bytes.
pub fn message(kernel_mast_hash: Digest) -> [u8; MESSAGE_LEN] {
    let mut message = [0; MESSAGE_LEN];
    for (bytes, element) in message
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip(kernel_mast_hash.values())
    {
        *bytes = element.value().to_le_bytes();
    }

    message
}

/// An ML-DSA-44 public key, encoded as FIPS 204 encodes it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PublicKey(pub [u8; PUBLIC_KEY_LEN]);

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", self.lock_script().key_digest.to_hex())
    }
}

impl PublicKey {
    /// The lock script that asks for a signature under this key.
    pub fn lock_script(&self) -> MlDsaLockScript {
        MlDsaLockScript {
            key_digest: ExpandedPublicKey::new(&self.0).digest(),
        }
    }
}

/// An ML-DSA-44 signature, encoded as FIPS 204 encodes it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Signature(pub [u8; SIGNATURE_LEN]);

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Signature(..)")
    }
}

/// An ML-DSA-44 key pair, `ML-DSA.KeyGen_internal(ξ)` of FIPS 204.
pub struct SigningKey {
    private: ml_dsa_44::PrivateKey,
    public: PublicKey,
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl SigningKey {
    /// The key pair whose seed is `xi`.
    pub fn from_seed(xi: &[u8; 32]) -> Self {
        let (public, private) = ml_dsa_44::KG::keygen_from_seed(xi);

        Self {
            private,
            public: PublicKey(public.into_bytes()),
        }
    }

    pub fn public_key(&self) -> PublicKey {
        self.public
    }

    /// The hedged signature, with the empty context string, on the kernel
    /// whose MAST hash is `kernel_mast_hash`.
    pub fn sign(&self, kernel_mast_hash: Digest) -> Signature {
        sign_with(&self.private, &message(kernel_mast_hash), &rand::random())
    }
}

/// `ML-DSA.Sign` of FIPS 204 under `private` on `message`, with the empty
/// context string and the randomness `rnd`, which is zero for a deterministic
/// signature.
fn sign_with(private: &ml_dsa_44::PrivateKey, message: &[u8], rnd: &[u8; 32]) -> Signature {
    let signature = private
        .try_sign_with_seed(rnd, message, &[])
        .expect("the context string is empty, so shorter than 256 bytes");

    Signature(signature)
}

/// The lock script that halts if and only if the transaction kernel's MAST
/// hash carries an ML-DSA-44 signature, with the empty context string, under
/// a public key whose expansion has the digest `key_digest`.
///
/// The public key and the signature are secret input, so the proof reveals
/// neither. The message is the kernel MAST hash, encoded by [`message`],
/// which the script writes to memory itself from its public input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MlDsaLockScript {
    pub key_digest: Digest,
}

impl MlDsaLockScript {
    /// Where the witness places the expanded public key.
    const KEY_ADDRESS: u64 = 1 << 20;

    /// Where the witness places the signature witness.
    const SIGNATURE_ADDRESS: u64 = 1 << 21;

    /// Where the script writes the message.
    const MESSAGE_ADDRESS: u64 = 1 << 22;

    pub fn lock_script(&self) -> LockScript {
        let mut library = Library::new();
        let verify = library.import(Box::new(MlDsa44Verify));

        // _ [txkmh] -> _, the elements in order, from the top of the stack,
        // each as its low and then its high u32 word
        let write_message = (0..Digest::LEN as u64)
            .flat_map(|i| {
                let address = Self::MESSAGE_ADDRESS + 2 * i;
                triton_asm!(
                    split
                    // _ [txkmh'] hi lo
                    push {address} write_mem 1 pop 1
                    push {address + 1} write_mem 1 pop 1
                )
            })
            .collect::<Vec<_>>();

        let push_key_digest = self
            .key_digest
            .values()
            .iter()
            .rev()
            .map(|element| triton_instr!(push element.value()))
            .collect::<Vec<_>>();

        let code = triton_asm!(
            read_io 5
            {&write_message}

            push {Self::KEY_ADDRESS}
            push {Self::SIGNATURE_ADDRESS}
            {&push_key_digest}
            push {Self::MESSAGE_ADDRESS}
            push {MESSAGE_LEN}
            call {verify}
            halt
        );

        [code, library.all_imports()].concat().into()
    }

    /// The witness for spending with `signature` under `public_key`, or
    /// `None` if the signature does not decode.
    ///
    /// The witness exists whether or not the signature verifies, and whether
    /// or not the key is this script's; the script halts if and only if both
    /// hold.
    pub fn unlock(
        &self,
        public_key: &PublicKey,
        signature: &Signature,
    ) -> Option<LockScriptAndWitness> {
        let key = ExpandedPublicKey::new(&public_key.0);
        let witness = SignatureWitness::new(&key, &signature.0)?;

        let mut ram = HashMap::new();
        insert_tables(&mut ram);
        insert_high_bits_table(&mut ram);
        for (address, word) in (Self::KEY_ADDRESS..).zip(key.encode()) {
            ram.insert(bfe!(address), word);
        }
        for (address, word) in (Self::SIGNATURE_ADDRESS..).zip(witness.encode()) {
            ram.insert(bfe!(address), word);
        }

        Some(LockScriptAndWitness::new_with_nondeterminism(
            self.lock_script().program,
            NonDeterminism::default().with_ram(ram),
        ))
    }
}

/// A receiving-address or viewing-address key in its ML-DSA variant: the
/// key, whose lock script is replaced by the [`MlDsaLockScript`] of a signing
/// key.
///
/// The key's own unlock-key preimage authorizes nothing, since the variant's
/// lock script does not ask for it. The key receives and recognizes UTXOs;
/// the signing key spends them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlDsaKey {
    key: SpendingKey,
    lock: MlDsaLockScript,
}

impl MlDsaKey {
    /// The variant of `key` whose lock script asks for a signature under
    /// `public_key`.
    pub fn new(key: SpendingKey, public_key: &PublicKey) -> Self {
        Self {
            key,
            lock: public_key.lock_script(),
        }
    }

    /// The key whose lock script the variant replaces, which receives and
    /// recognizes UTXOs.
    pub fn key(&self) -> &SpendingKey {
        &self.key
    }

    pub fn lock(&self) -> MlDsaLockScript {
        self.lock
    }

    /// The variant's address, which the wallet hands out to receive money
    /// from others.
    ///
    /// # Panics
    ///
    /// Panics if the key is a viewing-address key. The wallet pays change to
    /// those and hands them out to no one, so they have no address.
    pub fn to_address(&self) -> LockScriptHashAddress {
        let ReceivingAddress::Generation(address) = self.key.to_address() else {
            panic!("only a receiving-address key's variant has an address");
        };

        LockScriptHashAddress::new(&address, self.lock.lock_script().hash())
    }
}

#[cfg(test)]
mod tests {
    use fips204::traits::Verifier;
    use neptune_consensus::proof_abstractions::SecretWitness;
    use neptune_consensus::transaction::primitive_witness::PrimitiveWitness;
    use neptune_consensus::transaction::transaction_kernel::TransactionKernel;
    use neptune_consensus::transaction::utxo::Utxo;
    use neptune_consensus::transaction::validity::collect_lock_scripts::CollectLockScriptsWitness;
    use neptune_consensus::transaction::validity::collect_type_scripts::CollectTypeScriptsWitness;
    use neptune_consensus::transaction::validity::kernel_to_outputs::KernelToOutputsWitness;
    use neptune_consensus::transaction::validity::removal_records_integrity::RemovalRecordsIntegrityWitness;
    use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;
    use neptune_mutator_set::commit;
    use neptune_mutator_set::mutator_set_accumulator::MutatorSetAccumulator;
    use neptune_primitives::mast_hash::MastHash;
    use neptune_primitives::network::Network;
    use neptune_primitives::timestamp::Timestamp;
    use neptune_wallet::address::KeyType;
    use neptune_wallet::secret_key_material::SecretKeyMaterial;
    use neptune_wallet::transaction_details::TransactionDetails;
    use neptune_wallet::transaction_output::TxOutput;
    use neptune_wallet::unlocked_utxo::UnlockedUtxo;
    use neptune_wallet::utxo_notification::UtxoNotificationPayload;
    use proptest::prop_assert;
    use proptest::prop_assume;
    use proptest::strategy::Strategy;
    use proptest::strategy::ValueTree;
    use proptest::test_runner::TestRunner;
    use proptest_arbitrary_interop::arb;
    use serde::Deserialize;
    use sha2::Digest as _;
    use sha2::Sha256;
    use tasm_lib::prelude::Tip5;
    use test_strategy::proptest;

    use super::*;
    use crate::wallet::build::MAX_NPT_INPUTS;
    use crate::wallet::keys::SeedManager;

    /// A few of NIST's ACVP vectors for ML-DSA-44, with the expected keys and
    /// signatures replaced by their SHA-256 digests.
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Vectors {
        key_gen: Vec<KeyGenVector>,
        sig_gen: Vec<SigGenVector>,
    }

    #[derive(Deserialize)]
    struct KeyGenVector {
        seed: String,
        pk_sha256: String,
        sk_sha256: String,
    }

    #[derive(Deserialize)]
    struct SigGenVector {
        sk: String,
        message: String,
        rnd: String,
        signature_sha256: String,
    }

    fn vectors() -> Vectors {
        serde_json::from_str(include_str!("fips204_vectors.json")).unwrap()
    }

    fn sha256(bytes: &[u8]) -> String {
        hex::encode(Sha256::digest(bytes))
    }

    #[test]
    fn keygen_matches_fips_204_vectors() {
        for vector in vectors().key_gen {
            let xi = hex::decode(&vector.seed).unwrap().try_into().unwrap();
            let key = SigningKey::from_seed(&xi);
            assert_eq!(vector.pk_sha256, sha256(&key.public_key().0));
            assert_eq!(vector.sk_sha256, sha256(&key.private.clone().into_bytes()));
        }
    }

    /// One deterministic vector and one hedged.
    #[test]
    fn signing_matches_fips_204_vectors() {
        for vector in vectors().sig_gen {
            let sk = hex::decode(&vector.sk).unwrap().try_into().unwrap();
            let private = ml_dsa_44::PrivateKey::try_from_bytes(sk).unwrap();
            let message = hex::decode(&vector.message).unwrap();
            let rnd = hex::decode(&vector.rnd).unwrap().try_into().unwrap();
            let signature = sign_with(&private, &message, &rnd);
            assert_eq!(vector.signature_sha256, sha256(&signature.0));
        }
    }

    /// The signature that [`SigningKey::sign`] makes is FIPS 204's on the
    /// message, under the key pair's public key.
    #[proptest(cases = 5)]
    fn a_signature_verifies_outside_the_vm(
        #[strategy(arb())] xi: [u8; 32],
        #[strategy(arb())] kernel_mast_hash: Digest,
    ) {
        let key = SigningKey::from_seed(&xi);
        let signature = key.sign(kernel_mast_hash);
        let public = ml_dsa_44::PublicKey::try_from_bytes(key.public_key().0).unwrap();
        prop_assert!(public.verify(&message(kernel_mast_hash), &signature.0, &[]));
    }

    pub(crate) fn public_input(kernel: &TransactionKernel) -> PublicInput {
        PublicInput::new(kernel.mast_hash().reversed().values().to_vec())
    }

    /// The lock script halts on the signature of its key on the kernel, and
    /// crashes on a signature on another kernel, and on a signature under
    /// another key, its public key given or the lock script's.
    #[proptest(cases = 2)]
    fn the_lock_script_halts_iff_its_key_signed_the_kernel(
        #[strategy(arb())] xi: [u8; 32],
        #[strategy(arb())] other_xi: [u8; 32],
        #[strategy(arb())] kernel: TransactionKernel,
        #[strategy(arb())] other_kernel: TransactionKernel,
    ) {
        prop_assume!(xi != other_xi);
        prop_assume!(kernel.mast_hash() != other_kernel.mast_hash());
        let key = SigningKey::from_seed(&xi);
        let other_key = SigningKey::from_seed(&other_xi);
        let lock = key.public_key().lock_script();
        let halts = |public_key: &PublicKey, signature: &Signature| {
            lock.unlock(public_key, signature)
                .unwrap()
                .halts_gracefully(public_input(&kernel))
        };

        prop_assert!(halts(&key.public_key(), &key.sign(kernel.mast_hash())));
        prop_assert!(!halts(
            &key.public_key(),
            &key.sign(other_kernel.mast_hash())
        ));
        let foreign = other_key.sign(kernel.mast_hash());
        prop_assert!(!halts(&other_key.public_key(), &foreign));
        prop_assert!(!halts(&key.public_key(), &foreign));
    }

    /// A transaction that spends a UTXO under the lock script of `key`,
    /// signed by `signer` on the kernel the closure picks, the transaction's
    /// own if it returns `None`.
    fn spend(
        key: &SigningKey,
        signer: &SigningKey,
        signed_kernel: impl Fn(&TransactionKernel) -> Option<Digest>,
    ) -> PrimitiveWitness {
        const NOW: Timestamp = Timestamp::millis(1_800_000_000_000);

        let lock = key.public_key().lock_script();
        let amount = NativeCurrencyAmount::coins(1);
        let utxo = Utxo::new_native_currency(lock.lock_script().hash(), amount);
        let (sender_randomness, receiver_preimage): (Digest, Digest) =
            (rand::random(), rand::random());
        let mut mutator_set = MutatorSetAccumulator::default();
        let membership_proof =
            mutator_set.prove(Tip5::hash(&utxo), sender_randomness, receiver_preimage);
        mutator_set.add(&commit(
            Tip5::hash(&utxo),
            sender_randomness,
            receiver_preimage.hash(),
        ));

        // The kernel does not depend on the lock script's witness, so a
        // signature on any message stands in until the kernel is known.
        let stand_in = lock
            .unlock(&key.public_key(), &key.sign(Digest::default()))
            .unwrap();
        let details = TransactionDetails::new(
            UnlockedUtxo::unlock(utxo, stand_in, membership_proof),
            vec![TxOutput::no_notification_as_change(
                Utxo::new_native_currency(Digest::default(), amount),
                rand::random(),
                rand::random(),
            )],
            NativeCurrencyAmount::coins(0),
            None,
            NOW,
            mutator_set,
            Network::RegTest,
        );

        let mut witness = details.primitive_witness();
        let message = signed_kernel(&witness.kernel).unwrap_or(witness.kernel.mast_hash());
        witness.lock_scripts_and_witnesses[0] = lock
            .unlock(&signer.public_key(), &signer.sign(message))
            .unwrap();
        witness
    }

    /// A transaction spending a UTXO under the lock script is valid if and
    /// only if the key signed its own kernel.
    #[tokio::test]
    async fn a_spend_is_valid_iff_the_key_signed_its_kernel() {
        let key = SigningKey::from_seed(&rand::random());
        let other_key = SigningKey::from_seed(&rand::random());

        spend(&key, &key, |_| None).validate().await.unwrap();
        assert!(spend(&key, &key, |_| Some(rand::random()))
            .validate()
            .await
            .is_err());
        assert!(spend(&key, &other_key, |_| None).validate().await.is_err());
    }

    /// A variant has the signing key's lock script in place of the key's,
    /// for either key type with a variant.
    #[test]
    fn a_variant_differs_from_its_key_only_in_the_lock_script() {
        let seed_manager = SeedManager::legacy(SecretKeyMaterial(rand::random()));
        let public_key = SigningKey::from_seed(&rand::random()).public_key();
        for key_type in [KeyType::Generation, KeyType::ViewingAddress] {
            let key = seed_manager.spending_key(key_type, 3).unwrap();
            let variant = seed_manager.ml_dsa_key(key_type, 3, &public_key);
            assert_eq!(&key, variant.key());
            assert_eq!(public_key.lock_script(), variant.lock());
            assert_ne!(key.lock_script_hash(), variant.lock().lock_script().hash());
        }
    }

    /// A receiving-address key's variant address has the signing key's lock
    /// script hash,
    /// the key's receiver post-image, and notifications that the key
    /// decrypts.
    #[test]
    fn a_variant_address_pays_the_key_under_the_signing_keys_lock() {
        let seed_manager = SeedManager::legacy(SecretKeyMaterial(rand::random()));
        let public_key = SigningKey::from_seed(&rand::random()).public_key();
        let key = seed_manager.spending_key(KeyType::Generation, 3).unwrap();
        let address = seed_manager
            .ml_dsa_key(KeyType::Generation, 3, &public_key)
            .to_address();

        assert_eq!(
            public_key.lock_script().lock_script().hash(),
            address.lock_script_hash()
        );
        assert_eq!(
            key.to_address().privacy_digest(),
            address.receiver_postimage()
        );

        let payload = UtxoNotificationPayload::new(
            Utxo::new_native_currency(rand::random(), NativeCurrencyAmount::coins(1)),
            rand::random(),
        );
        let announcement = address.generate_announcement(&payload);
        assert_eq!(
            key.to_address().generate_announcement(payload.clone()),
            announcement
        );
        assert_eq!(
            (payload.utxo, payload.sender_randomness),
            key.decrypt(&announcement.message[2..]).unwrap()
        );
    }

    #[test]
    #[should_panic(expected = "only a receiving-address key's variant has an address")]
    fn a_viewing_address_keys_variant_has_no_address() {
        let seed_manager = SeedManager::legacy(SecretKeyMaterial(rand::random()));
        let public_key = SigningKey::from_seed(&[0; 32]).public_key();
        seed_manager
            .ml_dsa_key(KeyType::ViewingAddress, 0, &public_key)
            .to_address();
    }

    #[test]
    #[should_panic(expected = "has no ML-DSA variant")]
    fn a_symmetric_key_has_no_variant() {
        let seed_manager = SeedManager::legacy(SecretKeyMaterial(rand::random()));
        let public_key = SigningKey::from_seed(&[0; 32]).public_key();
        seed_manager.ml_dsa_key(KeyType::Symmetric, 0, &public_key);
    }

    /// The cost of the lock script, which does not depend on the kernel.
    ///
    /// Run with `--ignored --nocapture` to read it.
    #[proptest(cases = 1)]
    #[ignore = "a measurement, not an assertion"]
    fn lock_script_cost(
        #[strategy(arb())] xi: [u8; 32],
        #[strategy(arb())] kernel: TransactionKernel,
    ) {
        let key = SigningKey::from_seed(&xi);
        let lock = key.public_key().lock_script();
        let witness = lock
            .unlock(&key.public_key(), &key.sign(kernel.mast_hash()))
            .unwrap();
        let (aet, _) = VM::trace_execution(
            lock.lock_script().program,
            public_input(&kernel),
            witness.nondeterminism(),
        )
        .unwrap();

        println!("cycles: {}", aet.processor_trace.nrows());
        for table in [
            TableId::Program,
            TableId::Processor,
            TableId::OpStack,
            TableId::Ram,
            TableId::Hash,
            TableId::U32,
        ] {
            println!("{table}: {}", aet.height_of_table(table));
        }
        println!("padded height: {}", aet.padded_height());
    }

    /// Prove that `program` halts on `claim`'s input as `neptune-prover` does,
    /// and print the padded height, the wall time of executing and proving, and
    /// the process's peak memory during it.
    ///
    /// The peak is read from `/proc`, so it is known only on Linux. It counts
    /// memory that the process keeps from earlier proofs, so it is an upper
    /// bound.
    fn measure_proof(name: &str, program: Program, claim: &Claim, nondeterminism: NonDeterminism) {
        // Writing 5 resets the peak, `VmHWM`, to the memory now in use.
        let _ = std::fs::write("/proc/self/clear_refs", "5");
        let start = std::time::Instant::now();
        let (aet, _) = VM::trace_execution(program, (&claim.input).into(), nondeterminism).unwrap();
        let proof = Stark::default().prove(claim, &aet).unwrap();
        let elapsed = start.elapsed();

        let peak = std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|status| {
                let line = status.lines().find(|line| line.starts_with("VmHWM"))?;
                line.split_whitespace().nth(1)?.parse::<f64>().ok()
            })
            .map_or("unknown".to_string(), |kib| {
                format!("{:.1} GiB", kib / f64::from(1 << 20))
            });
        println!(
            "{name}: 2^{}, {:.1} s, peak {peak}",
            aet.padded_height().ilog2(),
            elapsed.as_secs_f64(),
        );
        assert!(Stark::default().verify(claim, &proof).is_ok());
    }

    /// The proving cost of the proofs of a proof collection besides its lock
    /// scripts', at 1 input and at the most inputs the wallet takes, and of the
    /// ML-DSA-44 lock script beside a hash lock's. The transaction is a
    /// generated one, whose only type script is `NativeCurrency`.
    ///
    /// A proof collection holds one lock script proof per input, proven one
    /// after another, and the lock script's cost does not depend on the
    /// transaction, so one is measured, three times. Run in release mode, with
    /// `--ignored --nocapture`.
    #[test]
    #[ignore = "a measurement, not an assertion"]
    fn proving_cost() {
        let mut runner = TestRunner::deterministic();
        for num_inputs in [1, MAX_NPT_INPUTS] {
            println!("--- {num_inputs} inputs, 2 outputs, 2 announcements");
            let witness = PrimitiveWitness::arbitrary_with_size_numbers(Some(num_inputs), 2, 2)
                .new_tree(&mut runner)
                .unwrap()
                .current();
            let measure = |name: &str, part: &dyn SecretWitness| {
                measure_proof(name, part.program(), &part.claim(), part.nondeterminism());
            };
            measure(
                "removal records integrity",
                &RemovalRecordsIntegrityWitness::from(&witness),
            );
            measure(
                "collect lock scripts",
                &CollectLockScriptsWitness::from(&witness),
            );
            measure("kernel to outputs", &KernelToOutputsWitness::from(&witness));
            measure(
                "collect type scripts",
                &CollectTypeScriptsWitness::from(&witness),
            );
            let input = [
                witness.kernel.mast_hash(),
                Tip5::hash(&witness.input_utxos),
                Tip5::hash(&witness.output_utxos),
            ]
            .into_iter()
            .flat_map(|digest| digest.reversed().values())
            .collect::<Vec<_>>();
            for script in &witness.type_scripts_and_witnesses {
                let claim = Claim::new(script.program.hash()).with_input(input.clone());
                measure_proof(
                    "type script",
                    script.program.clone(),
                    &claim,
                    script.nondeterminism(),
                );
            }
        }

        println!("--- one lock script");
        let kernel_mast_hash: Digest = rand::random();
        let key = SigningKey::from_seed(&rand::random());
        let ml_dsa = key
            .public_key()
            .lock_script()
            .unlock(&key.public_key(), &key.sign(kernel_mast_hash))
            .unwrap();
        let hash_lock = LockScriptAndWitness::standard_hash_lock_from_preimage(rand::random());
        for (name, lock) in [
            ("hash lock", &hash_lock),
            ("ML-DSA-44 lock", &ml_dsa),
            ("ML-DSA-44 lock", &ml_dsa),
            ("ML-DSA-44 lock", &ml_dsa),
        ] {
            let claim = Claim::new(lock.program.hash())
                .with_input(kernel_mast_hash.reversed().values().to_vec());
            measure_proof(name, lock.program.clone(), &claim, lock.nondeterminism());
        }
    }
}
