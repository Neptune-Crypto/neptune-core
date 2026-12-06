use neptune_consensus::transaction::lock_script::LockScript;
use neptune_consensus::transaction::lock_script::LockScriptAndWitness;
use neptune_consensus::transaction::transaction_kernel::TransactionKernel;
use neptune_consensus::transaction::transaction_kernel::TransactionKernelField;
use neptune_consensus::transaction::validity::tasm::authenticate_txk_field::AuthenticateTxkField;
use neptune_mutator_set::addition_record::AdditionRecord;
use neptune_primitives::mast_hash::MastHash;
use sha3::Digest as _;
use tasm_lib::data_type::DataType;
use tasm_lib::hashing::algebraic_hasher::hash_varlen::HashVarlen;
use tasm_lib::hashing::keccak::hash::Sha3_256StaticSize;
use tasm_lib::hashing::keccak::keccak_f1600::KeccakF1600;
use tasm_lib::hashing::keccak::tables::insert_tables;
use tasm_lib::hashing::keccak::tables::CheckKeccakTables;
use tasm_lib::memory::encode_to_memory;
use tasm_lib::memory::FIRST_NON_DETERMINISTICALLY_INITIALIZED_MEMORY_ADDRESS;
use tasm_lib::prelude::Digest;
use tasm_lib::prelude::Library;
use tasm_lib::triton_vm::prelude::*;

/// The number of bytes of a hash-lock secret, and of its SHA3-256 image.
const SECRET_LEN: usize = 32;

/// The eight `u32`s of `bytes`, each read little-endian from four consecutive
/// bytes, as field elements. This is how tasm-lib's SHA3-256 holds a byte
/// string.
fn words(bytes: &[u8; SECRET_LEN]) -> Vec<BFieldElement> {
    bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|&word| BFieldElement::new(u32::from_le_bytes(word).into()))
        .collect()
}

/// The SHA3-256 image `c` of a hash-lock secret `s`.
pub fn sha3_256(secret: &[u8; SECRET_LEN]) -> [u8; SECRET_LEN] {
    sha3::Sha3_256::digest(secret).into()
}

/// A lock script that opens if and only if the spender knows a 32-byte secret
/// `s` with `H(c) = post_image`, where `c = SHA3-256(s)` is read as eight
/// little-endian `u32`s and `H` is `Tip5::hash_varlen`.
///
/// It locks a SOFuN order's reward, and its code is the cancel path of
/// [`SsoLockScript`], so that one secret opens either.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sha3HashLock {
    pub post_image: Digest,
}

impl Sha3HashLock {
    /// The secret does not hash to the post-image.
    const WRONG_SECRET_ERROR: i128 = 1_000_582;

    /// Where the witness places the secret: in non-deterministic memory, and
    /// past any encoding of the outputs that [`SsoLockScript`]'s fill path
    /// places at its start.
    const SECRET_ADDRESS: BFieldElement = BFieldElement::new(1 << 31);

    /// The hash lock whose secret has SHA3-256 image `image`.
    pub fn from_image(image: &[u8; SECRET_LEN]) -> Self {
        Self {
            post_image: Tip5::hash_varlen(&words(image)),
        }
    }

    /// The hash lock whose secret is `secret`.
    pub fn from_secret(secret: &[u8; SECRET_LEN]) -> Self {
        Self::from_image(&sha3_256(secret))
    }

    /// `_ → _`, crashing unless the secret in memory opens the lock.
    fn check(&self, library: &mut Library) -> Vec<LabelledInstruction> {
        let keccak = KeccakF1600::allocate(library);
        let check_tables = library.import(Box::new(CheckKeccakTables));
        let sha3_256 = library.import(Box::new(Sha3_256StaticSize::new(keccak, SECRET_LEN)));
        let hash_varlen = library.import(Box::new(HashVarlen));

        triton_asm!(
            call {check_tables}
            push {Self::SECRET_ADDRESS}
            call {sha3_256}
            // _ *image

            push {SECRET_LEN / 4}
            call {hash_varlen}
            // _ [H(image)]

            {&push_digest(self.post_image)}
            assert_vector error_id {Self::WRONG_SECRET_ERROR}
            pop 5
        )
    }

    pub fn lock_script(&self) -> LockScript {
        let mut library = Library::new();
        let check = self.check(&mut library);
        [triton_asm!(read_io 5 {&check} halt), library.all_imports()]
            .concat()
            .into()
    }

    /// The memory that holds `secret` for [`Self::check`], and the tables
    /// SHA3-256 reads.
    fn memory(
        secret: &[u8; SECRET_LEN],
    ) -> std::collections::HashMap<BFieldElement, BFieldElement> {
        let mut ram = std::collections::HashMap::new();
        insert_tables(&mut ram);
        for (address, word) in (0..).zip(words(secret)) {
            ram.insert(Self::SECRET_ADDRESS + bfe!(address), word);
        }

        ram
    }

    /// The witness for opening the lock with `secret`.
    pub fn unlock(&self, secret: &[u8; SECRET_LEN]) -> LockScriptAndWitness {
        LockScriptAndWitness::new_with_nondeterminism(
            self.lock_script().program,
            NonDeterminism::default().with_ram(Self::memory(secret)),
        )
    }
}

/// The instructions that push `digest`, its first element on top.
fn push_digest(digest: Digest) -> Vec<LabelledInstruction> {
    digest
        .values()
        .iter()
        .rev()
        .map(|elem| triton_instr!(push elem.value()))
        .collect()
}

/// The lock script of a standing swap order, which admits two spending paths.
///
///  - **Cancel.** The [`Sha3HashLock`] on `cancel_post_image` opens.
///  - **Fill.** Some element of `admissible_outputs` is among the
///    transaction's outputs, as authenticated against the kernel MAST hash.
///
/// A divined word selects the path: zero selects the fill and every other
/// word the cancel. The script halts if and only if the selected path's
/// condition holds. The fill path never computes SHA3-256, which costs some
/// hundred times as much as the fill itself.
///
/// The admissible set is hard-coded, one member per possible payment. A
/// configuration with a fully determined demanded UTXO has one member. SOFuN
/// orders have many.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsoLockScript {
    pub cancel_post_image: Digest,
    pub admissible_outputs: Vec<AdditionRecord>,
}

impl SsoLockScript {
    /// An index into the outputs list that is out of range.
    const OUTPUT_INDEX_ERROR: i128 = 1_000_580;

    /// The output at the divined index is not admissible.
    const FILL_ERROR: i128 = 1_000_581;

    /// Where the fill witness places the encoding of the outputs field.
    const OUTPUTS_ADDRESS: BFieldElement = FIRST_NON_DETERMINISTICALLY_INITIALIZED_MEMORY_ADDRESS;

    /// The selector that chooses the cancel path. Every nonzero word does.
    const CANCEL: u64 = 1;

    /// The selector that chooses the fill path.
    const FILL: u64 = 0;

    fn hash_lock(&self) -> Sha3HashLock {
        Sha3HashLock {
            post_image: self.cancel_post_image,
        }
    }

    pub fn lock_script(&self) -> LockScript {
        let mut library = Library::new();
        let authenticate_outputs = library.import(Box::new(AuthenticateTxkField(
            TransactionKernelField::Outputs,
        )));
        let check_secret = self.hash_lock().check(&mut library);

        let compare_digests = DataType::Digest.compare();

        // _ [ar] matches -> _ [ar] (matches + [ar == member])
        let count_match = |member: &AdditionRecord| {
            triton_asm!(
                dup 5 dup 5 dup 5 dup 5 dup 5
                {&push_digest(member.canonical_commitment)}
                {&compare_digests}
                add
            )
        };
        let count_matches = self
            .admissible_outputs
            .iter()
            .flat_map(count_match)
            .collect::<Vec<_>>();

        let outputs_address = Self::OUTPUTS_ADDRESS;
        let last_word_of_first_output = outputs_address + bfe!(Digest::LEN as u64);

        let dispatch = triton_asm!(
            read_io 5
            // _ [txkmh]

            divine 1
            skiz call cancel
            call fill
            halt
        );

        let cancel = triton_asm!(
            // _ [txkmh] -> halts or crashes
            cancel:
                {&check_secret}
                halt
        );

        let fill = triton_asm!(
            // _ [txkmh] -> _
            fill:
                push {outputs_address}
                divine 1
                // _ [txkmh] *outputs outputs_size

                call {authenticate_outputs}
                // _

                divine 1
                // _ i
                push {outputs_address} read_mem 1 pop 1
                // _ i num_outputs

                dup 1 lt
                assert error_id {Self::OUTPUT_INDEX_ERROR}
                // _ i

                push {Digest::LEN} mul
                push {last_word_of_first_output} add
                read_mem 5 pop 1
                // _ [output[i]]

                push 0
                {&count_matches}
                // _ [output[i]] matches

                push 0 eq push 0 eq
                assert error_id {Self::FILL_ERROR}

                pop 5
                return
        );

        [dispatch, cancel, fill, library.all_imports()]
            .concat()
            .into()
    }

    /// The witness for cancelling the order with the hash-lock secret.
    pub fn cancel(&self, secret: &[u8; SECRET_LEN]) -> LockScriptAndWitness {
        LockScriptAndWitness::new_with_nondeterminism(
            self.lock_script().program,
            NonDeterminism::new(bfe_vec![Self::CANCEL]).with_ram(Sha3HashLock::memory(secret)),
        )
    }

    /// The witness for filling the order with `kernel`, if one of its outputs
    /// is admissible.
    pub fn fill(&self, kernel: &TransactionKernel) -> Option<LockScriptAndWitness> {
        let output_index = kernel
            .outputs
            .iter()
            .position(|output| self.admissible_outputs.contains(output))?;

        self.fill_at(kernel, output_index)
    }

    /// The fill witness pointing at `kernel.outputs[output_index]`, or `None`
    /// if that output does not exist. The witness exists whether or not the
    /// output is admissible; it halts if and only if it is.
    fn fill_at(
        &self,
        kernel: &TransactionKernel,
        output_index: usize,
    ) -> Option<LockScriptAndWitness> {
        self.witness(kernel, Self::FILL, output_index)
    }

    /// The witness with `selector` that points the fill path at
    /// `kernel.outputs[output_index]`, or `None` if that output does not
    /// exist.
    fn witness(
        &self,
        kernel: &TransactionKernel,
        selector: u64,
        output_index: usize,
    ) -> Option<LockScriptAndWitness> {
        if output_index >= kernel.outputs.len() {
            return None;
        }

        let outputs_size = kernel.outputs.encode().len();
        let tokens = bfe_vec![selector, outputs_size as u64, output_index as u64];

        let mut ram = std::collections::HashMap::new();
        encode_to_memory(&mut ram, Self::OUTPUTS_ADDRESS, &kernel.outputs);

        let nondeterminism = NonDeterminism::new(tokens)
            .with_digests(kernel.mast_path(TransactionKernelField::Outputs))
            .with_ram(ram);

        Some(LockScriptAndWitness::new_with_nondeterminism(
            self.lock_script().program,
            nondeterminism,
        ))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use proptest::collection::vec;
    use proptest::prop_assert;
    use proptest::prop_assert_eq;
    use proptest::prop_assume;
    use proptest_arbitrary_interop::arb;
    use test_strategy::proptest;

    use super::*;
    use crate::standing_swap_order::sofun::NUM_GRID_POINTS;

    pub(crate) fn public_input(kernel: &TransactionKernel) -> PublicInput {
        PublicInput::new(kernel.mast_hash().reversed().values().to_vec())
    }

    pub(crate) fn with_outputs(
        kernel: &TransactionKernel,
        outputs: Vec<AdditionRecord>,
    ) -> TransactionKernel {
        neptune_consensus::transaction::transaction_kernel::TransactionKernelModifier::default()
            .outputs(outputs)
            .modify(kernel.clone())
    }

    /// `Ok` if the run halts, and otherwise the error ID of the assertion it
    /// fails, or `None` if it fails otherwise.
    fn outcome(
        program: Program,
        public_input: PublicInput,
        nondeterminism: NonDeterminism,
    ) -> Result<(), Option<i128>> {
        let Err(error) = VM::run(program, public_input, nondeterminism) else {
            return Ok(());
        };
        match error.source {
            InstructionError::AssertionFailed(assertion)
            | InstructionError::VectorAssertionFailed(_, assertion) => Err(assertion.id),
            _ => Err(None),
        }
    }

    #[proptest(cases = 10)]
    fn hash_lock_opens_iff_the_secret_is_right(
        #[strategy(arb())] secret: [u8; SECRET_LEN],
        #[strategy(arb())] wrong_secret: [u8; SECRET_LEN],
        #[strategy(arb())] kernel: TransactionKernel,
    ) {
        prop_assume!(secret != wrong_secret);
        let lock = Sha3HashLock::from_secret(&secret);
        prop_assert!(lock.unlock(&secret).halts_gracefully(public_input(&kernel)));

        let outcome = outcome(
            lock.lock_script().program,
            public_input(&kernel),
            NonDeterminism::default().with_ram(Sha3HashLock::memory(&wrong_secret)),
        );
        prop_assert_eq!(Err(Some(Sha3HashLock::WRONG_SECRET_ERROR)), outcome);
    }

    /// The script hashes with SHA3-256 as the `sha3` crate does, on 32 zero
    /// bytes, whose image is a known test vector.
    #[test]
    fn hash_lock_agrees_with_the_sha3_crate() {
        let image = sha3_256(&[0; SECRET_LEN]);
        assert_eq!(
            "9e6291970cb44dd94008c79bcaf9d86f18b4b49ba5b2a04781db7199ed3b9e4e",
            image
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
        );
        assert_eq!(
            Sha3HashLock::from_secret(&[0; SECRET_LEN]),
            Sha3HashLock::from_image(&image)
        );
        assert!(Sha3HashLock::from_image(&image)
            .unlock(&[0; SECRET_LEN])
            .halts_gracefully(PublicInput::new(bfe_vec![0; Digest::LEN])));
    }

    #[proptest(cases = 10)]
    fn cancel_with_secret_halts(
        #[strategy(arb())] secret: [u8; SECRET_LEN],
        #[strategy(arb())] admissible_outputs: Vec<AdditionRecord>,
        #[strategy(arb())] kernel: TransactionKernel,
    ) {
        let order = SsoLockScript {
            cancel_post_image: Sha3HashLock::from_secret(&secret).post_image,
            admissible_outputs,
        };
        prop_assert!(order
            .cancel(&secret)
            .halts_gracefully(public_input(&kernel)));
    }

    #[proptest(cases = 10)]
    fn cancel_with_wrong_secret_and_no_fill_crashes(
        #[strategy(arb())] secret: [u8; SECRET_LEN],
        #[strategy(arb())] wrong_secret: [u8; SECRET_LEN],
        #[strategy(arb())] admissible_outputs: Vec<AdditionRecord>,
        #[strategy(arb())] kernel: TransactionKernel,
    ) {
        prop_assume!(secret != wrong_secret);
        let order = SsoLockScript {
            cancel_post_image: Sha3HashLock::from_secret(&secret).post_image,
            admissible_outputs,
        };
        let kernel = with_outputs(&kernel, vec![]);
        prop_assert!(!order
            .cancel(&wrong_secret)
            .halts_gracefully(public_input(&kernel)));
    }

    #[proptest(cases = 20)]
    fn fill_halts_iff_an_output_is_admissible(
        #[strategy(arb())] cancel_post_image: Digest,
        #[strategy(vec(arb(), 1..4))] admissible_outputs: Vec<AdditionRecord>,
        #[strategy(arb())] other_outputs: Vec<AdditionRecord>,
        #[strategy(arb())] kernel: TransactionKernel,
        #[strategy(0..=#other_outputs.len())] position: usize,
        #[strategy(0..#admissible_outputs.len())] member: usize,
    ) {
        let order = SsoLockScript {
            cancel_post_image,
            admissible_outputs,
        };

        let unpaid = with_outputs(&kernel, other_outputs.clone());
        prop_assert!(order.fill(&unpaid).is_none());
        for output_index in 0..other_outputs.len() {
            let witness = order.fill_at(&unpaid, output_index).unwrap();
            prop_assert!(!witness.halts_gracefully(public_input(&unpaid)));
        }
        prop_assert!(order.fill_at(&unpaid, other_outputs.len()).is_none());

        let mut outputs = other_outputs;
        outputs.insert(position, order.admissible_outputs[member]);
        let paid = with_outputs(&kernel, outputs);
        let witness = order.fill(&paid).unwrap();
        prop_assert!(witness.halts_gracefully(public_input(&paid)));

        // The same witness against another kernel fails authentication.
        prop_assert!(!witness.halts_gracefully(public_input(&unpaid)));
    }

    /// The selector alone chooses the path. A zero selector fails without the
    /// reward even though memory holds the right secret, and a nonzero one
    /// fails with a wrong secret even though the witness points the fill path
    /// at the reward.
    #[proptest(cases = 10)]
    fn the_selector_alone_chooses_the_path(
        #[strategy(arb())] secret: [u8; SECRET_LEN],
        #[strategy(arb())] wrong_secret: [u8; SECRET_LEN],
        #[strategy(arb())] admissible_output: AdditionRecord,
        #[strategy(vec(arb(), 1..4))] other_outputs: Vec<AdditionRecord>,
        #[strategy(arb())] kernel: TransactionKernel,
    ) {
        prop_assume!(secret != wrong_secret);
        prop_assume!(!other_outputs.contains(&admissible_output));
        let order = SsoLockScript {
            cancel_post_image: Sha3HashLock::from_secret(&secret).post_image,
            admissible_outputs: vec![admissible_output],
        };

        // The fill path's witness, with `selector`, pointing at the last
        // output of `kernel`, and memory that also holds `secret`.
        let run = |kernel: &TransactionKernel, selector, secret| {
            let outputs_size = kernel.outputs.encode().len();
            let index = kernel.outputs.len() - 1;
            let mut ram = Sha3HashLock::memory(secret);
            encode_to_memory(&mut ram, SsoLockScript::OUTPUTS_ADDRESS, &kernel.outputs);
            let nondeterminism =
                NonDeterminism::new(bfe_vec![selector, outputs_size as u64, index as u64])
                    .with_digests(kernel.mast_path(TransactionKernelField::Outputs))
                    .with_ram(ram);

            outcome(
                order.lock_script().program,
                public_input(kernel),
                nondeterminism,
            )
        };

        let unpaid = with_outputs(&kernel, other_outputs.clone());
        prop_assert_eq!(
            Err(Some(SsoLockScript::FILL_ERROR)),
            run(&unpaid, SsoLockScript::FILL, &secret)
        );

        let paid = with_outputs(&kernel, [other_outputs, vec![admissible_output]].concat());
        prop_assert_eq!(
            Err(Some(Sha3HashLock::WRONG_SECRET_ERROR)),
            run(&paid, SsoLockScript::CANCEL, &wrong_secret)
        );

        // The same witnesses with the other selector halt.
        prop_assert_eq!(Ok(()), run(&unpaid, SsoLockScript::CANCEL, &secret));
        prop_assert_eq!(Ok(()), run(&paid, SsoLockScript::FILL, &wrong_secret));
    }

    /// One output fills two orders whose admissible sets meet. The lock
    /// script cannot see the other order, so nothing here rejects it; what
    /// keeps the sets apart is a fresh seed per order, which is a wallet
    /// requirement rather than a script one.
    #[proptest(cases = 20)]
    fn one_output_fills_two_orders(
        #[strategy(arb())] first_post_image: Digest,
        #[strategy(arb())] second_post_image: Digest,
        #[strategy(arb())] shared_output: AdditionRecord,
        #[strategy(arb())] kernel: TransactionKernel,
    ) {
        let order = |cancel_post_image| SsoLockScript {
            cancel_post_image,
            admissible_outputs: vec![shared_output],
        };
        let first = order(first_post_image);
        let second = order(second_post_image);
        prop_assume!(first != second);

        // One reward, paid once.
        let kernel = with_outputs(&kernel, vec![shared_output]);
        for order in [first, second] {
            prop_assert!(order
                .fill(&kernel)
                .unwrap()
                .halts_gracefully(public_input(&kernel)));
        }
    }

    #[proptest(cases = 20)]
    fn reward_set_can_have_one_member(
        #[strategy(arb())] cancel_post_image: Digest,
        #[strategy(arb())] admissible_output: AdditionRecord,
        #[strategy(vec(arb(), 1..4))] other_outputs: Vec<AdditionRecord>,
        #[strategy(arb())] kernel: TransactionKernel,
    ) {
        prop_assume!(!other_outputs.contains(&admissible_output));
        let order = SsoLockScript {
            cancel_post_image,
            admissible_outputs: vec![admissible_output],
        };

        let unpaid = with_outputs(&kernel, other_outputs.clone());
        prop_assert!(order.fill(&unpaid).is_none());

        let paid = with_outputs(&kernel, [other_outputs, vec![admissible_output]].concat());
        prop_assert!(order
            .fill(&paid)
            .unwrap()
            .halts_gracefully(public_input(&paid)));
    }

    /// Proving cost along its two axes: the output count and the size of the
    /// admissible set.
    ///
    /// The output count is the cheaper one. The membership check reads one
    /// output, which is constant, but authenticating the outputs field hashes
    /// it in full, so the trace grows by about one and a half cycles per
    /// output: 226 at one output, 610 at 128.
    ///
    /// The admissible set is the expensive one, at 25 cycles per member. SOFuN's
    /// 26-point grid costs 851 cycles where a one-member general swap order
    /// costs 226. The grid dominates the output count until a transaction has
    /// some four hundred outputs.
    ///
    /// Neither sets the padded height, which is 2^16 for every fill here. The
    /// program table has one row per word of the program, and the cancel
    /// path's SHA3-256 makes the program some 26,800 words long. The cancel
    /// path itself is at 2^18.
    ///
    /// Run with `--ignored --nocapture` to read the table.
    #[proptest(cases = 1)]
    #[ignore = "a measurement, not an assertion"]
    fn fill_cost_by_output_count(#[strategy(arb())] kernel: TransactionKernel) {
        // The general swap order, and the SOFuN grid.
        for num_admissible in [1, NUM_GRID_POINTS as usize] {
            let admissible_outputs = (0..num_admissible)
                .map(|i| AdditionRecord::new(Digest::new(bfe_array![i as u64, 0, 0, 0, 0])))
                .collect::<Vec<_>>();
            let paid_with = admissible_outputs[num_admissible - 1];
            let order = SsoLockScript {
                cancel_post_image: Digest::default(),
                admissible_outputs,
            };
            let program = order.lock_script().program;

            println!("{num_admissible} admissible;  outputs  cycles  program table  padded height");
            for log2_num_outputs in 0..8 {
                let num_outputs = 1 << log2_num_outputs;
                let mut outputs = vec![AdditionRecord::new(Digest::default()); num_outputs];
                outputs[num_outputs - 1] = paid_with;

                let kernel = with_outputs(&kernel, outputs);
                let witness = order.fill(&kernel).unwrap();
                let (aet, _) = VM::trace_execution(
                    program.clone(),
                    public_input(&kernel),
                    witness.nondeterminism(),
                )
                .unwrap();
                println!(
                    "               {num_outputs:7}  {:6}  {:13}  {:13}",
                    aet.processor_trace.nrows(),
                    aet.height_of_table(TableId::Program),
                    aet.padded_height()
                );
            }
        }

        let secret = [0; SECRET_LEN];
        let order = SsoLockScript {
            cancel_post_image: Sha3HashLock::from_secret(&secret).post_image,
            admissible_outputs: vec![
                AdditionRecord::new(Digest::default());
                NUM_GRID_POINTS as usize
            ],
        };
        let witness = order.cancel(&secret);
        let (aet, _) = VM::trace_execution(
            order.lock_script().program,
            public_input(&kernel),
            witness.nondeterminism(),
        )
        .unwrap();
        println!(
            "cancel: {} cycles, {} u32 table rows, padded height {}",
            aet.processor_trace.nrows(),
            aet.height_of_table(TableId::U32),
            aet.padded_height()
        );
    }

    /// A spender who points one past the last output, at an admissible record
    /// they placed in memory right after the authenticated outputs, is stopped
    /// by the index check and by nothing else.
    #[proptest(cases = 20)]
    fn fill_past_the_last_output_crashes(
        #[strategy(arb())] cancel_post_image: Digest,
        #[strategy(arb())] admissible_output: AdditionRecord,
        #[strategy(arb())] kernel: TransactionKernel,
    ) {
        let order = SsoLockScript {
            cancel_post_image,
            admissible_outputs: vec![admissible_output],
        };
        prop_assume!(!kernel.outputs.contains(&admissible_output));

        let num_outputs = kernel.outputs.len();
        let outputs_size = kernel.outputs.encode().len();
        let tokens = bfe_vec![SsoLockScript::FILL, outputs_size as u64, num_outputs as u64];

        let mut ram = std::collections::HashMap::new();
        encode_to_memory(&mut ram, SsoLockScript::OUTPUTS_ADDRESS, &kernel.outputs);
        encode_to_memory(
            &mut ram,
            SsoLockScript::OUTPUTS_ADDRESS + bfe!(outputs_size as u64),
            &admissible_output,
        );

        let nondeterminism = NonDeterminism::new(tokens)
            .with_digests(kernel.mast_path(TransactionKernelField::Outputs))
            .with_ram(ram);

        let error = VM::run(
            order.lock_script().program,
            public_input(&kernel),
            nondeterminism,
        )
        .unwrap_err();
        let InstructionError::AssertionFailed(assertion) = error.source else {
            panic!("expected a failed assertion, got {}", error.source);
        };
        prop_assert_eq!(Some(SsoLockScript::OUTPUT_INDEX_ERROR), assertion.id);
    }
}
