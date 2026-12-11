pub mod block_appendix;
pub mod block_body;
pub mod block_extra_data;
pub mod block_header;
#[cfg(test)]
mod block_height_tests;
pub mod block_kernel;
pub mod block_transaction;
pub mod block_validation_error;
pub mod guesser_receiver_data;
pub mod mutator_set_update;
pub mod pow;
pub(crate) mod premine;
pub mod proof_of_work_puzzle;
#[cfg(any(test, feature = "test-helpers"))]
pub mod test_helpers;
pub mod validity;

use std::sync::Arc;
use std::sync::OnceLock;

use block_appendix::BlockAppendix;
use block_appendix::MAX_NUM_CLAIMS;
use block_body::BlockBody;
use block_header::BlockHeader;
use block_kernel::BlockKernel;
use block_validation_error::BlockValidationError;
use get_size2::GetSize;
use itertools::Itertools;
use mutator_set_update::MutatorSetUpdate;
use neptune_mutator_set::addition_record::AdditionRecord;
use neptune_mutator_set::commit;
use neptune_mutator_set::mutator_set_accumulator::MutatorSetAccumulator;
use neptune_mutator_set::removal_record::removal_record_list::RemovalRecordList;
use neptune_mutator_set::removal_record::RemovalRecord;
use neptune_primitives::block_height::BlockHeight;
use neptune_primitives::block_height::BLOCKS_PER_GENERATION;
use neptune_primitives::block_height::NUM_BLOCKS_SKIPPED_BECAUSE_REBOOT;
use neptune_primitives::difficulty_control::difficulty_control;
use neptune_primitives::difficulty_control::Difficulty;
use neptune_primitives::difficulty_control::ProofOfWork;
use neptune_primitives::mast_hash::HasDiscriminant;
use neptune_primitives::mast_hash::MastHash;
use neptune_primitives::network::Network;
use neptune_primitives::timestamp::Timestamp;
use num_traits::CheckedSub;
use num_traits::Zero;
use rand::rngs::StdRng;
use rand::RngExt;
use rand::SeedableRng;
use serde::Deserialize;
use serde::Serialize;
use strum::EnumCount;
use tasm_lib::triton_vm::prelude::*;
use tasm_lib::twenty_first::math::b_field_element::BFieldElement;
use tasm_lib::twenty_first::math::bfield_codec::BFieldCodec;
use tasm_lib::twenty_first::tip5::digest::Digest;
use tasm_lib::twenty_first::util_types::mmr::mmr_accumulator::MmrAccumulator;
use tasm_lib::twenty_first::util_types::mmr::mmr_trait::Mmr;
use tracing::info;
use tracing::warn;
use validity::block_primitive_witness::BlockPrimitiveWitness;
use validity::block_program::BlockProgram;
use validity::block_proof_witness::BlockProofWitness;
use validity::knows_block_extra_data::KnowsBlockExtraData;
use validity::knows_block_extra_data::KnowsBlockExtraDataWitness;
use validity::knows_mutator_set::KnowsMutatorSet;
use validity::knows_mutator_set::KnowsMutatorSetWitness;
use validity::predecessor_is_valid::ParentBlockInfo;
use validity::predecessor_is_valid::PredecessorIsValid;
use validity::predecessor_is_valid::PredecessorIsValidWitness;
use validity::swbf_update::aggregation::SwbfUpdateAggregation;
use validity::swbf_update::leaf::CorrectSwbfUpdateWitness;
use validity::swbf_update::removal_index_commitment::RemovalIndexCommitment;
use validity::swbf_update::swbfi_peaks_after_removals::SwbfiPeaksAfterRemovals;
use validity::swbf_update::ClaimOutput;

use super::transaction::transaction_kernel::TransactionKernelProxy;
use super::type_scripts::native_currency_amount::NativeCurrencyAmount;
use crate::block::block_header::BlockHeaderField;
use crate::block::block_header::BlockPow;
use crate::block::block_kernel::BlockKernelField;
use crate::block::block_transaction::BlockTransaction;
use crate::block::guesser_receiver_data::GuesserReceiverData;
use crate::block::pow::LustrationStatus;
use crate::block::pow::PowMastPaths;
use crate::consensus_rule_set::ConsensusRuleSet;
use crate::consensus_rule_set::LustrationRule;
use crate::proof_abstractions::proof_builder::ProofBuilder;
use crate::proof_abstractions::tasm::program::TritonProgram;
use crate::proof_abstractions::tasm::program::TritonVmProofJobOptions;
use crate::proof_abstractions::triton_vm_job_queue::TritonVmJobQueue;
use crate::proof_abstractions::verifier::verify;
use crate::proof_abstractions::SecretWitness;
use crate::transaction::transaction_kernel::TransactionLustrationError;
use crate::transaction::validity::neptune_proof::Proof;

/// With removal records only represented by their absolute index set, the block
/// size limit of 1.000.000 `BFieldElement`s allows for a "balanced" block
/// (equal number of inputs and outputs, no announcements) of ~10.000
/// input and outputs. To prevent an attacker from making it costly to run an
/// archival node, the number of outputs is restricted. For simplicity though
/// this limit is enforced for inputs, outputs, and announcements. This
/// restriction on the number of announcements also makes it feasible for
/// wallets to scan through all.
pub(crate) const MAX_NUM_INPUTS_OUTPUTS_ANNOUNCEMENTS: usize = 1 << 14;

/// The hash of each network's genesis block, computed once.
static GENESIS_DIGESTS: OnceLock<std::sync::Mutex<Vec<(Network, Digest)>>> = OnceLock::new();

/// Duration of timelock for half of all mining rewards.
///
/// Half the block subsidy is liquid immediately. Half of it is locked for this
/// time period. Likewise, half the guesser fee is liquid immediately; and half
/// is time locked for this period.
pub const MINING_REWARD_TIME_LOCK_PERIOD: Timestamp = Timestamp::years(3);

pub const INITIAL_BLOCK_SUBSIDY: NativeCurrencyAmount = NativeCurrencyAmount::coins(128);

/// Blocks with timestamps too far into the future are invalid. Reject blocks
/// whose timestamp exceeds now with this value or more.
pub const FUTUREDATING_LIMIT: Timestamp = Timestamp::millis(60001);

/// The size of the premine, 831488 coins.
pub const PREMINE_MAX_SIZE: NativeCurrencyAmount = NativeCurrencyAmount::coins(831488);

/// All blocks have proofs except the genesis block
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, BFieldCodec, GetSize, Default)]
#[cfg_attr(any(test, feature = "arbitrary-impls"), derive(arbitrary::Arbitrary))]
pub enum BlockProof {
    Genesis,
    #[default]
    Invalid,
    SingleProof(Proof),
}

impl BlockProof {
    /// First word of the encoding of [`Self::SingleProof`].
    pub const SINGLE_PROOF_DISCRIMINANT: u64 = 2;

    /// Number of words the encoding of [`Self::SingleProof`] puts before the
    /// actual proof's encoding: discriminant and the proof's length.
    pub const SINGLE_PROOF_PREFIX_LEN: u64 = 2;
}

/// Witness data required for consensus-required claims activated with hard fork
/// epsilon.
#[derive(Debug, Clone)]
pub struct ComposerWitness {
    pub knows_ams: KnowsMutatorSetWitness,
    pub prev_block_transaction_mutator_set: MutatorSetAccumulator,

    /// For the claim to know the predecessor's block extra data. None if the
    /// rules do not require it.
    pub knows_block_extra_data: Option<KnowsBlockExtraDataWitness>,

    /// What the composer proved for an earlier proposal on the same
    /// predecessor, to build on.
    pub previous: Option<ComposerProofs>,
}

/// The claims a composer proved for a proposal, with their proofs.
#[derive(Debug, Clone)]
pub struct ComposerProofs {
    /// The composer's claim to know the mutator set after the predecessor.
    /// None where the rules do not ask for it.
    pub knows_mutator_set: Option<(Claim, Proof)>,

    /// The composer's claim to know the predecessor's block extra data. None if
    /// not required by the rules.
    pub knows_block_extra_data: Option<(Claim, Proof)>,

    /// The root of the SWBF update tree over the block transaction's first
    /// inputs, as many as the root's output counts.
    pub swbf_update: (Claim, Proof),
}

/// Public fields of `Block` are read-only, enforced by #[readonly::make].
/// Modifications are possible only through `Block` methods.
///
/// Example:
///
/// test: verify that compile fails on an attempt to mutate block
/// internals directly (bypassing encapsulation)
///
/// ```compile_fail,E0594
/// use neptune_consensus::block::Block;
/// use neptune_primitives::network::Network;
/// use neptune_consensus::prelude::twenty_first::math::b_field_element::BFieldElement;
/// use tasm_lib::prelude::Digest;
///
/// let mut block = Block::genesis(Network::RegTest);
///
/// let height = block.kernel.header.height;
///
/// let nonce = Digest::default();
///
/// // this line fails to compile because we try to
/// // mutate an internal field.
/// block.kernel.header.pow.nonce = nonce;
/// ```
// ## About the private `digest` field:
//
// The `digest` field represents the `Block` hash.  It is an optimization so
// that the hash can be lazily computed at most once (per modification).
//
// It is wrapped in `OnceLock<_>` for interior mutability because (a) the hash()
// method is used in many methods that are `&self` and (b) because `Block` is
// passed between tasks/threads, and thus `Rc<RefCell<_>>` is not an option.
//
// The field must be reset whenever the Block is modified.  As such, we should
// not permit direct modification of internal fields, particularly `kernel`
//
// Therefore `[readonly::make]` is used to make public `Block` fields read-only
// (not mutable) outside of this module.  All methods that modify Block also
// reset the `digest` field.
//
// We manually implement `PartialEq` and `Eq` so that digest field will not be
// compared.  Otherwise, we could have identical blocks except one has
// initialized digest field and the other has not.
//
// The field should not be serialized, so it has the `#[serde(skip)]` attribute.
// Upon deserialization, the field will have Digest::default() which is desired
// so that the digest will be recomputed if/when hash() is called.
//
// We likewise skip the field for `BFieldCodec`, and `GetSize` because there
// exist no impls for `OnceLock<_>` so derive fails.
//
// A unit test-suite exists in module tests::digest_encapsulation.
#[readonly::make]
#[derive(Debug, Clone, Serialize, Deserialize, BFieldCodec, GetSize)]
pub struct Block {
    /// Everything but the proof
    pub kernel: BlockKernel,

    pub proof: BlockProof,

    // this is only here as an optimization for Block::hash()
    // so that we lazily compute the hash at most once.
    #[serde(skip)]
    #[bfield_codec(ignore)]
    #[get_size(ignore)]
    digest: OnceLock<Digest>,
}

impl MastHash for Block {
    type FieldEnum = BlockField;

    fn mast_sequences(&self) -> Vec<Vec<BFieldElement>> {
        vec![self.kernel.mast_hash().encode(), self.proof.encode()]
    }
}

#[derive(Debug, Copy, Clone, EnumCount)]
pub enum BlockField {
    Kernel,
    Proof,
}

impl HasDiscriminant for BlockField {
    fn discriminant(&self) -> usize {
        *self as usize
    }
}

impl PartialEq for Block {
    fn eq(&self, other: &Self) -> bool {
        // TBD: is it faster overall to compare hashes or equality
        // of kernel and blocktype fields?
        // In the (common?) case where hash has already been
        // computed for both `Block` comparing hash equality
        // should be faster.
        self.hash() == other.hash()
    }
}
impl Eq for Block {}

impl Block {
    /// The composer's witness is required from hard fork epsilon on. Returns
    /// the block along with proofs built for it such that a later proposal
    /// built on the same block can reuse expensive proofs.
    pub async fn block_template_from_block_primitive_witness(
        primitive_witness: BlockPrimitiveWitness,
        timestamp: Timestamp,
        composer_witness: Option<ComposerWitness>,
        triton_vm_job_queue: Arc<TritonVmJobQueue>,
        proof_job_options: TritonVmProofJobOptions,
    ) -> anyhow::Result<(Block, Option<ComposerProofs>)> {
        let network = proof_job_options.job_settings.network;
        let body = primitive_witness.body().to_owned();
        let header = primitive_witness.header(timestamp, network.target_block_interval());
        let consensus_rule_set = ConsensusRuleSet::infer_from(network, header.height);
        let mut proven = vec![];
        let mut composer_proofs = None;
        if consensus_rule_set.requires_predecessor_claim() && !network.use_mock_proof() {
            let composer_witness = composer_witness.ok_or_else(|| {
                anyhow::anyhow!(
                    "a block at height {} needs the composer's witness",
                    header.height
                )
            })?;
            let (previous_knows_mutator_set, previous_knows_block_extra_data, previous_swbf_update) =
                composer_witness
                    .previous
                    .map(|previous| {
                        (
                            previous.knows_mutator_set,
                            previous.knows_block_extra_data,
                            Some(previous.swbf_update),
                        )
                    })
                    .unwrap_or_default();
            let knows_mutator_set = if consensus_rule_set.miners_must_prove_ams_knowledge(network) {
                Some(match previous_knows_mutator_set {
                    Some(proven) => proven,
                    None => {
                        Self::prove_knows_mutator_set(
                            composer_witness.knows_ams,
                            consensus_rule_set,
                            triton_vm_job_queue.clone(),
                            proof_job_options.clone(),
                        )
                        .await?
                    }
                })
            } else {
                None
            };
            proven.extend(knows_mutator_set.clone());
            let knows_block_extra_data =
                if ConsensusRuleSet::miners_must_prove_extra_data_knowledge(network, header.height)
                {
                    Some(match previous_knows_block_extra_data {
                        Some(proven) => proven,
                        None => {
                            let witness =
                                composer_witness.knows_block_extra_data.ok_or_else(|| {
                                    anyhow::anyhow!(
                                    "a block at height {} needs the predecessor's block extra data",
                                    header.height
                                )
                                })?;
                            Self::prove_knows_block_extra_data(
                                witness,
                                consensus_rule_set,
                                triton_vm_job_queue.clone(),
                                proof_job_options.clone(),
                            )
                            .await?
                        }
                    })
                } else {
                    None
                };
            proven.extend(knows_block_extra_data.clone());
            proven.push(
                Self::prove_predecessor_is_valid(
                    &primitive_witness.predecessor_block,
                    &body,
                    composer_witness.prev_block_transaction_mutator_set,
                    triton_vm_job_queue.clone(),
                    proof_job_options.clone(),
                )
                .await?,
            );
            let swbf_update = Self::prove_swbf_update(
                primitive_witness.transaction().inputs_with_chunk_data(),
                &primitive_witness.predecessor_block,
                header.height,
                previous_swbf_update,
                triton_vm_job_queue.clone(),
                proof_job_options.clone(),
            )
            .await?;
            proven.push(swbf_update.clone());
            composer_proofs = Some(ComposerProofs {
                knows_mutator_set,
                knows_block_extra_data,
                swbf_update,
            });
        }
        let parent_digest = primitive_witness.predecessor_block.hash();
        let parent_mutator_set = primitive_witness
            .predecessor_block
            .mutator_set_accumulator_after()?;
        let (appendix, proof) = {
            let block_proof_witness = BlockProofWitness::produce(primitive_witness, proven);
            let appendix = block_proof_witness.appendix();
            let required = BlockAppendix::consensus_claims(
                &body,
                header.height,
                parent_digest,
                &parent_mutator_set,
                network,
            );
            anyhow::ensure!(
                required.iter().all(|claim| appendix.find(claim).is_some()),
                "the appendix must hold the claims the rules require"
            );
            let claim = BlockProgram::claim(&body, &appendix, consensus_rule_set);

            let proof = ProofBuilder::new()
                .program(BlockProgram.program())
                .claim(claim)
                .nondeterminism(|| block_proof_witness.nondeterminism())
                .job_queue(triton_vm_job_queue)
                .proof_job_options(proof_job_options)
                .build()
                .await?;

            (appendix, BlockProof::SingleProof(proof))
        };

        Ok((Block::new(header, body, appendix, proof), composer_proofs))
    }

    /// The claim that the predecessor is valid, with its proof, for a block
    /// with this body.
    async fn prove_predecessor_is_valid(
        predecessor: &Block,
        body: &BlockBody,
        prev_block_transaction_mutator_set: MutatorSetAccumulator,
        triton_vm_job_queue: Arc<TritonVmJobQueue>,
        proof_job_options: TritonVmProofJobOptions,
    ) -> anyhow::Result<(Claim, Proof)> {
        let network = proof_job_options.job_settings.network;
        let program = PredecessorIsValid::new();
        let claim = PredecessorIsValid::claim_about(predecessor, body.mast_hash(), network);
        let witness =
            PredecessorIsValidWitness::new(predecessor, body, prev_block_transaction_mutator_set);
        info!("Proving that the predecessor is valid");
        let proof = ProofBuilder::new()
            .program(program.program())
            .claim(claim.clone())
            .nondeterminism(|| witness.nondeterminism(&program, network))
            .job_queue(triton_vm_job_queue)
            .proof_job_options(proof_job_options)
            .build()
            .await?;
        Ok((claim, proof))
    }

    /// The composer's claim to know the mutator set after the predecessor,
    /// with its proof.
    async fn prove_knows_mutator_set(
        witness: KnowsMutatorSetWitness,
        consensus_rule_set: ConsensusRuleSet,
        triton_vm_job_queue: Arc<TritonVmJobQueue>,
        proof_job_options: TritonVmProofJobOptions,
    ) -> anyhow::Result<(Claim, Proof)> {
        let claim = witness
            .claim()
            .about_version(consensus_rule_set.triton_proof_version().version());
        info!("Proving knowledge of the mutator set after the predecessor");
        let proof = ProofBuilder::new()
            .program(KnowsMutatorSet.program())
            .claim(claim.clone())
            .nondeterminism(|| witness.nondeterminism())
            .job_queue(triton_vm_job_queue)
            .proof_job_options(proof_job_options)
            .build()
            .await?;
        Ok((claim, proof))
    }

    /// The composer's claim to know the predecessor's block extra data, with
    /// its proof.
    async fn prove_knows_block_extra_data(
        witness: KnowsBlockExtraDataWitness,
        consensus_rule_set: ConsensusRuleSet,
        triton_vm_job_queue: Arc<TritonVmJobQueue>,
        proof_job_options: TritonVmProofJobOptions,
    ) -> anyhow::Result<(Claim, Proof)> {
        let claim = witness
            .claim()
            .about_version(consensus_rule_set.triton_proof_version().version());
        info!("Proving knowledge of the predecessor's block extra data");
        let proof = ProofBuilder::new()
            .program(KnowsBlockExtraData.program())
            .claim(claim.clone())
            .nondeterminism(|| witness.nondeterminism())
            .job_queue(triton_vm_job_queue)
            .proof_job_options(proof_job_options)
            .build()
            .await?;
        Ok((claim, proof))
    }

    /// The SWBF update root claim of a block with these inputs (packed, with
    /// their chunk data) on this predecessor, with its proof. Given the root
    /// of an earlier proposal's tree, over the first inputs, the tree is
    /// extended by the inputs after those instead of proven from the start.
    ///
    /// Proof verifies the leaf proofs [`CorrectSwbfUpdateWitness::leaves`], and
    /// guarantees to meet the required proof complexity.
    async fn prove_swbf_update(
        inputs: &[RemovalRecord],
        predecessor: &Block,
        height: BlockHeight,
        previous_root: Option<(Claim, Proof)>,
        triton_vm_job_queue: Arc<TritonVmJobQueue>,
        proof_job_options: TritonVmProofJobOptions,
    ) -> anyhow::Result<(Claim, Proof)> {
        let network = proof_job_options.job_settings.network;
        let floor = ConsensusRuleSet::infer_from(network, height).min_swbf_padded_rows(network);
        let mutator_set = predecessor.mutator_set_accumulator_after()?;
        let start = std::time::Instant::now();
        let prove = |claim, program, nondeterminism| {
            let proof = ProofBuilder::new()
                .program(program)
                .claim(claim)
                .nondeterminism(move || nondeterminism)
                .job_queue(triton_vm_job_queue.clone())
                .proof_job_options(proof_job_options.clone())
                .build();
            async { proof.await.map(tasm_lib::triton_vm::proof::Proof::from) }
        };
        let (claim, proof) = match previous_root {
            Some((root_claim, root_proof)) => {
                let covered = ClaimOutput::try_parse(&root_claim.output).ok_or_else(|| {
                    anyhow::anyhow!("the root must have the SWBF update claim's layout")
                })?;
                let allow_big_chunks = ConsensusRuleSet::HardforkDelta.allow_big_chunks();
                let unpacked = RemovalRecordList::try_unpack(inputs.to_vec(), allow_big_chunks)?;
                let (covered_inputs, gained) = unpacked.split_at(covered.count);
                let gained = RemovalRecordList::pack(gained.to_vec(), allow_big_chunks);
                let after_covered = SwbfiPeaksAfterRemovals::try_apply_removals(
                    &RemovalRecordList::pack(covered_inputs.to_vec(), allow_big_chunks),
                    &mutator_set,
                )
                .ok_or_else(|| anyhow::anyhow!("the covered inputs must be removable"))?;
                info!(
                    "Extending the SWBF update tree over {} inputs by {} inputs",
                    covered.count,
                    unpacked.len() - covered.count
                );
                let leaves = CorrectSwbfUpdateWitness::appended_leaves(
                    &gained,
                    &after_covered,
                    covered.last_leaf_index.value() + 1,
                );
                SwbfUpdateAggregation::new()
                    .extend(
                        (root_claim, root_proof.into()),
                        covered_inputs,
                        &leaves,
                        prove,
                    )
                    .await?
            }
            None => {
                info!(
                    "Sizing the SWBF update tree for {} inputs at a floor of {floor} padded rows; \
                     one VM trace per leaf",
                    inputs.len()
                );
                let leaves = CorrectSwbfUpdateWitness::leaves(inputs, &mutator_set, floor);
                info!(
                    "Proving the SWBF update tree: {} leaves and {} aggregations",
                    leaves.len(),
                    leaves.len() - 1
                );
                SwbfUpdateAggregation::new().tree(&leaves, prove).await?
            }
        };
        info!("SWBF update tree proven in {:.0?}", start.elapsed());
        Ok((claim, Proof::from(proof)))
    }

    async fn make_block_template_with_valid_proof(
        predecessor: Block,
        transaction: BlockTransaction,
        block_timestamp: Timestamp,
        composer_witness: Option<ComposerWitness>,
        triton_vm_job_queue: Arc<TritonVmJobQueue>,
        proof_job_options: TritonVmProofJobOptions,
    ) -> anyhow::Result<(Block, Option<ComposerProofs>)> {
        let new_height = predecessor.header().height.next();
        let network = proof_job_options.job_settings.network;
        let consensus_rule_set = ConsensusRuleSet::infer_from(network, new_height);
        let tx_claim = BlockAppendix::transaction_validity_claim(
            transaction.kernel.mast_hash(),
            consensus_rule_set,
        );
        assert!(
            verify(
                tx_claim.clone(),
                transaction.proof.clone().into_single_proof(),
                network
            )
            .await,
            "Transaction proof must be valid to generate a block"
        );

        assert!(
            transaction.kernel.merge_bit,
            "Merge-bit must be set in transactions before they can be included in blocks."
        );
        let primitive_witness = BlockPrimitiveWitness::new(predecessor, transaction, network);
        Self::block_template_from_block_primitive_witness(
            primitive_witness,
            block_timestamp,
            composer_witness,
            triton_vm_job_queue,
            proof_job_options,
        )
        .await
    }

    /// Compose a block.
    ///
    /// Create a block with valid block proof, but without proof-of-work. The
    /// composer's witness is required from hard fork epsilon on where the
    /// network proves.
    pub async fn compose(
        predecessor: Block,
        transaction: BlockTransaction,
        block_timestamp: Timestamp,
        composer_witness: Option<ComposerWitness>,
        triton_vm_job_queue: Arc<TritonVmJobQueue>,
        proof_job_options: TritonVmProofJobOptions,
    ) -> anyhow::Result<(Block, Option<ComposerProofs>)> {
        Self::make_block_template_with_valid_proof(
            predecessor,
            transaction,
            block_timestamp,
            composer_witness,
            triton_vm_job_queue,
            proof_job_options,
        )
        .await
    }

    /// Returns the block Digest
    ///
    /// performance note:
    ///
    /// The digest is never computed until hash() is called.  Subsequent calls
    /// will not recompute it unless the Block was modified since the last call.
    #[inline]
    pub fn hash(&self) -> Digest {
        *self.digest.get_or_init(|| self.mast_hash())
    }

    #[inline]
    fn unset_digest(&mut self) {
        // note: this replaces the OnceLock so the digest will be calc'd in hash()
        self.digest = Default::default();
    }

    /// Set the guesser digest in the block's header.
    ///
    /// Note: this causes the block digest to change.
    #[inline]
    pub fn set_header_guesser_data(&mut self, guesser_data: GuesserReceiverData) {
        self.kernel.header.guesser_receiver_data = guesser_data;
        self.unset_digest();
    }

    /// Set the version field consistently, in the block header, and in the pow
    /// field of the header.
    pub fn set_header_version(&mut self, version: BFieldElement) {
        self.kernel.header.version = version;
        self.kernel.header.pow.set_version_in_pow(version);
        self.unset_digest();
    }

    /// Set the lustration status found in the block's header.
    ///
    /// Note: this causes the block digest to change.
    pub fn set_lustration_status(&mut self, lustration_status: LustrationStatus) {
        self.kernel
            .header
            .pow
            .set_lustration_status(lustration_status);
        self.unset_digest();
    }

    #[cfg(any(test, feature = "test-helpers"))]
    pub fn set_unparseable_lustration_status(&mut self) {
        self.kernel.header.pow.set_unparseable_lustration_status();
        self.unset_digest();
    }

    /// Test-only mutable access to the block kernel.
    ///
    /// `Block`'s fields are read-only outside the module in which the type is
    /// defined (see `#[readonly::make]`). Tests that need to corrupt a block's
    /// internals from elsewhere in the crate go through this accessor. Mutating
    /// the kernel invalidates the cached digest.
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn kernel_mut(&mut self) -> &mut BlockKernel {
        self.unset_digest();
        &mut self.kernel
    }

    /// Test-only mutable access to the block proof.
    ///
    /// See [`Block::kernel_mut`] for why this accessor exists.
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn proof_mut(&mut self) -> &mut BlockProof {
        self.unset_digest();
        &mut self.proof
    }

    /// sets header timestamp, difficulty and, optionally, cumulative proof of
    /// work.
    ///
    /// These must be set as a pair or triplet because the difficulty depends
    /// on the timestamp, and may change with it. Depending on the consensus
    /// rules, the cumulative proof of work must also be updated.
    ///
    /// note: this causes block digest to change.
    #[inline]
    pub fn set_difficulty_related_fields(
        &mut self,
        timestamp: Timestamp,
        difficulty: Difficulty,
        cumulative_proof_of_work: Option<ProofOfWork>,
    ) {
        self.kernel.header.timestamp = timestamp;
        self.kernel.header.difficulty = difficulty;
        if let Some(cumulative_proof_of_work) = cumulative_proof_of_work {
            self.kernel.header.cumulative_proof_of_work = cumulative_proof_of_work;
        }

        self.unset_digest();
    }

    #[inline]
    pub fn header(&self) -> &BlockHeader {
        &self.kernel.header
    }

    #[inline]
    pub fn body(&self) -> &BlockBody {
        &self.kernel.body
    }

    /// Return the mutator set as it looks after the application of this block.
    ///
    /// Includes the guesser-fee UTXOs which are not included by the
    /// `mutator_set_accumulator` field on the block body.
    pub fn mutator_set_accumulator_after(
        &self,
    ) -> Result<MutatorSetAccumulator, BlockValidationError> {
        let guesser_fee_addition_records = self.guesser_fee_addition_records()?;
        let msa = self
            .body()
            .mutator_set_accumulator_after(guesser_fee_addition_records);

        Ok(msa)
    }

    #[inline]
    pub fn appendix(&self) -> &BlockAppendix {
        &self.kernel.appendix
    }

    /// The number of coins that can be printed into existence with the mining
    /// a block with this height.
    pub fn block_subsidy(block_height: BlockHeight) -> NativeCurrencyAmount {
        let mut reward: NativeCurrencyAmount = INITIAL_BLOCK_SUBSIDY;
        let generation = block_height.get_generation();

        for _ in 0..generation {
            reward.div_two();

            // Early return here is important bc of test-case generators with
            // arbitrary block heights.
            if reward.is_zero() {
                return NativeCurrencyAmount::zero();
            }
        }

        reward
    }

    /// returns coinbase reward amount for this block.
    ///
    /// note that this amount may differ from self::block_subsidy(self.height)
    /// because a miner can choose to accept less than the calculated reward amount.
    pub fn coinbase_amount(&self) -> NativeCurrencyAmount {
        // A block must always have a Coinbase.
        // we impl this method in part to cement that guarantee.
        self.body()
            .transaction_kernel
            .coinbase
            .unwrap_or_else(NativeCurrencyAmount::zero)
    }

    /// The hash of the network's genesis block, computed once.
    pub fn genesis_digest(network: Network) -> Digest {
        let digests = GENESIS_DIGESTS.get_or_init(Default::default);
        let known = digests
            .lock()
            .unwrap()
            .iter()
            .find(|(known, _)| *known == network)
            .map(|(_, digest)| *digest);
        known.unwrap_or_else(|| {
            let digest = Self::genesis(network).hash();
            digests.lock().unwrap().push((network, digest));
            digest
        })
    }

    pub fn genesis(network: Network) -> Self {
        let premine_distribution = Self::premine_distribution();
        let total_premine_amount = premine_distribution
            .iter()
            .map(|(_receiving_address, amount)| *amount)
            .sum();

        let mut genesis_tx_outputs = vec![];
        for ((receiving_address, _amount), utxo) in
            premine_distribution.iter().zip(Self::premine_utxos())
        {
            let utxo_digest = Tip5::hash(&utxo);
            // generate randomness for mutator set commitment
            // Sender randomness cannot be random because there is no sender.
            let bad_randomness = Self::premine_sender_randomness(network);

            let receiver_digest = receiving_address.receiver_digest;

            // Add pre-mine UTXO to MutatorSet
            let addition_record = commit(utxo_digest, bad_randomness, receiver_digest);

            // Add pre-mine UTXO + commitment to coinbase transaction
            genesis_tx_outputs.push(addition_record)
        }

        let mut genesis_mutator_set = MutatorSetAccumulator::default();
        for addition_record in &genesis_tx_outputs {
            genesis_mutator_set.add(addition_record);
        }

        let genesis_txk = TransactionKernelProxy {
            inputs: vec![],
            outputs: genesis_tx_outputs,
            fee: NativeCurrencyAmount::coins(0),
            timestamp: network.launch_date(),
            announcements: vec![],
            coinbase: Some(total_premine_amount),
            mutator_set_hash: MutatorSetAccumulator::default().hash(),
            merge_bit: false,
        }
        .into_kernel();

        let body: BlockBody = BlockBody::new(
            genesis_txk,
            genesis_mutator_set.clone(),
            MmrAccumulator::new_from_leafs(vec![]),
            MmrAccumulator::new_from_leafs(vec![]),
        );

        let header = BlockHeader::genesis(network);

        let appendix = BlockAppendix::default();

        Self::new(header, body, appendix, BlockProof::Genesis)
    }

    pub fn new(
        header: BlockHeader,
        body: BlockBody,
        appendix: BlockAppendix,
        block_proof: BlockProof,
    ) -> Self {
        let kernel = BlockKernel::new(header, body, appendix);
        Self {
            digest: OnceLock::default(), // calc'd in hash()
            kernel,
            proof: block_proof,
        }
    }

    /// Verify a block. It is assumed that `previous_block` is valid.
    /// Note that this function does **not** check that the block has enough
    /// proof of work; that must be done separately by the caller, for instance
    /// by calling [`Self::has_proof_of_work`].
    pub async fn is_valid(&self, previous_block: &Block, now: Timestamp, network: Network) -> bool {
        match self.validate(previous_block, now, network).await {
            Ok(_) => true,
            Err(e) => {
                warn!("{e}");
                false
            }
        }
    }

    /// Verify a block without knowledge of its parent, and return a detailed
    /// error on failure.
    ///
    /// The mutator set after the parent must be provided. Everything else
    /// relating to the parent is read from the block's claim about its
    /// predecessor. The claim's rules do not reach below the activation
    /// height, so the caller must compare the returned info's
    /// `activation_parent_hash` against the hash it knows.
    pub async fn validate_tip(
        &self,
        parent_mutator_set: &MutatorSetAccumulator,
        now: Timestamp,
        network: Network,
    ) -> Result<ParentBlockInfo, BlockValidationError> {
        let required_piv = PredecessorIsValid::required_claim(
            self.body().mast_hash(),
            self.header().height,
            network,
        );

        let parent_info = self
            .appendix()
            .find(&required_piv)
            .and_then(|claim| PredecessorIsValid::parse_output(&claim.output))
            .ok_or(BlockValidationError::AppendixMissingClaim)?;
        self.validate_except_proof(&parent_info, parent_mutator_set, None, now, network)?;

        // 1.c) 1.d)
        self.validate_proof(network).await?;

        Ok(parent_info)
    }

    /// Verify a block against previous block and return detailed error
    ///
    /// This method assumes that the previous block is valid.
    ///
    /// Note that this function does **not** check that the block has enough
    /// proof of work; that must be done separately by the caller, for instance
    /// by calling [`Self::has_proof_of_work`].
    pub async fn validate(
        &self,
        previous_block: &Block,
        now: Timestamp,
        network: Network,
    ) -> Result<(), BlockValidationError> {
        // 0.a)
        if previous_block.header().height.next() != self.header().height {
            return Err(BlockValidationError::BlockHeight);
        }

        let parent_mutator_set = previous_block.mutator_set_accumulator_after()?;
        let parent_info = PredecessorIsValid::new().parent_block_info(
            previous_block,
            &ConsensusRuleSet::epoch_table(network, self.header().height),
            Block::genesis_digest(network),
        );
        self.validate_except_proof(
            &parent_info,
            &parent_mutator_set,
            Some(&previous_block.body().block_mmr_accumulator),
            now,
            network,
        )?;

        // 1.c) 1.d)
        self.validate_proof(network).await
    }

    /// Every rule except the block's proof.
    fn validate_except_proof(
        &self,
        parent: &ParentBlockInfo,
        parent_mutator_set: &MutatorSetAccumulator,
        parent_block_mmr_accumulator: Option<&MmrAccumulator>,
        now: Timestamp,
        network: Network,
    ) -> Result<(), BlockValidationError> {
        // Note that there is a correspondence between the logic here and the
        // error types in `BlockValidationError`.

        let new_height = self.header().height;
        let consensus_rule_set = ConsensusRuleSet::infer_from(network, new_height);
        let Some(parent_height) = new_height.previous() else {
            return Err(BlockValidationError::BlockHeight);
        };

        // 0.b)
        if parent.hash != self.kernel.header.prev_block_digest {
            return Err(BlockValidationError::PrevBlockDigest);
        }

        // 0.c)
        if let Some(parent_block_mmr_accumulator) = parent_block_mmr_accumulator {
            let mut mmra = parent_block_mmr_accumulator.clone();
            mmra.append(parent.hash);
            if mmra != self.kernel.body.block_mmr_accumulator {
                return Err(BlockValidationError::BlockMmrUpdate);
            }
        }

        // 0.d)
        if parent.timestamp + network.minimum_block_time() > self.kernel.header.timestamp {
            return Err(BlockValidationError::MinimumBlockTime);
        }

        // 0.e)
        let expected_difficulty =
            if Self::should_reset_difficulty(network, self.header().timestamp, parent.timestamp) {
                network.genesis_difficulty()
            } else {
                difficulty_control(
                    self.header().timestamp,
                    parent.timestamp,
                    parent.difficulty,
                    network.target_block_interval(),
                    parent_height,
                )
            };

        let new_difficulty = self.kernel.header.difficulty;
        if new_difficulty != expected_difficulty {
            return Err(BlockValidationError::Difficulty);
        }

        // 0.f)
        let delta_difficulty = if consensus_rule_set.use_parent_difficulty() {
            parent.difficulty
        } else {
            new_difficulty
        };
        let expected_cumulative_proof_of_work = parent.cumulative_proof_of_work + delta_difficulty;
        if self.header().cumulative_proof_of_work != expected_cumulative_proof_of_work {
            return Err(BlockValidationError::CumulativeProofOfWork);
        }

        // Everything that does not depend on the predecessor, except the
        // block's proof.
        self.solo_validate_without_proof(now, network)?;

        // 1.a) 1.b)
        let required_claims = BlockAppendix::consensus_claims(
            self.body(),
            new_height,
            parent.hash,
            parent_mutator_set,
            network,
        );
        self.validate_appendix(&required_claims)?;

        // 2.a)
        let inputs = RemovalRecordList::try_unpack(
            self.body().transaction_kernel.inputs.clone(),
            consensus_rule_set.allow_big_chunks(),
        )
        .map_err(BlockValidationError::from)?;

        // 2.b)
        let verify_chunk_data = consensus_rule_set.block_carries_chunk_data();
        let msa_before = parent_mutator_set.clone();
        if verify_chunk_data {
            for removal_record in &inputs {
                if !msa_before.can_remove(removal_record) {
                    return Err(BlockValidationError::RemovalRecordsValidity);
                }
            }
        }

        // 2.y)
        if !verify_chunk_data
            && self
                .body()
                .transaction_kernel
                .inputs
                .iter()
                .any(|input| !input.target_chunks.is_empty())
        {
            return Err(BlockValidationError::RemovalRecordsCarryChunkData);
        }

        // 2.t)
        if msa_before.hash() != parent.mutator_set_hash_after
            || msa_before.hash() != self.body().transaction_kernel.mutator_set_hash
        {
            return Err(BlockValidationError::TransactionMutatorSetMismatch);
        }

        let after_removals = if verify_chunk_data {
            SwbfiPeaksAfterRemovals::try_apply_removals(
                &self.body().transaction_kernel.inputs,
                &msa_before,
            )
        } else {
            // Read the mutator set after the removals from the claim that
            // covers the SWBF update. It's part of the output
            let inputs = inputs.iter().map(|x| x.absolute_indices).collect_vec();
            required_claims
                .last()
                .and_then(|shape| self.appendix().find(shape))
                .and_then(|claim| ClaimOutput::try_parse(&claim.output))
                .and_then(|output| {
                    SwbfiPeaksAfterRemovals::try_apply_removals_from_peaks(
                        &inputs,
                        &msa_before,
                        output.swbfi_peaks,
                    )
                })
        };

        // 2.d)
        let msa = if verify_chunk_data {
            let mutator_set_update = MutatorSetUpdate::new(
                inputs.clone(),
                self.body().transaction_kernel.outputs.clone(),
            );
            let mut msa = msa_before;
            mutator_set_update.apply_to_accumulator_unsafe(&mut msa);
            msa
        } else {
            let mut msa = after_removals
                .clone()
                .ok_or(BlockValidationError::MutatorSetUpdateIntegrity)?;
            for output in &self.body().transaction_kernel.outputs {
                msa.add(output);
            }
            msa
        };

        // 2.e)
        if msa.hash() != self.body().mutator_set_accumulator.hash() {
            return Err(BlockValidationError::MutatorSetUpdateIntegrity);
        }
        if consensus_rule_set.requires_predecessor_claim() {
            let swbf_claim = required_claims
                .last()
                .expect("the SWBF update claim comes last");
            self.validate_swbf_update_claim(
                swbf_claim,
                after_removals.as_ref(),
                consensus_rule_set.min_swbf_padded_rows(network),
            )?;
        }

        let first_lustration_block = ConsensusRuleSet::first_lustration_block(network);
        if new_height >= first_lustration_block {
            let last_aocl_leaf_index = self.body().max_aocl_leaf_index();
            let transparency_rule =
                ConsensusRuleSet::lustration_rule(network, new_height, last_aocl_leaf_index)
                    .expect("Must have transparency rule if height exceeds first such block");

            // 2.m)
            let Ok(read) = self.header().pow.lustration_status() else {
                return Err(BlockValidationError::BadLustrationCounterEncoding);
            };

            match transparency_rule {
                LustrationRule::Initial(expected) => {
                    // 2.p
                    if read.counter != expected.counter {
                        return Err(BlockValidationError::BadLustrationCounter {
                            got: read.counter,
                            expected: expected.counter,
                        });
                    }

                    // 2.q
                    if read.max_lustrating_aocl_leaf_index
                        != expected.max_lustrating_aocl_leaf_index
                    {
                        return Err(BlockValidationError::BadLustrationAoclThreshold {
                            got: read.max_lustrating_aocl_leaf_index,
                            expected: expected.max_lustrating_aocl_leaf_index,
                        });
                    }
                }
                LustrationRule::Updated { initial_counter } => {
                    // 2.n)
                    let Some(parent) = parent.lustration_status else {
                        return Err(BlockValidationError::BadLustrationCounterEncodingOfParent);
                    };

                    // 2.q
                    if read.max_lustrating_aocl_leaf_index != parent.max_lustrating_aocl_leaf_index
                    {
                        return Err(BlockValidationError::BadLustrationAoclThreshold {
                            got: read.max_lustrating_aocl_leaf_index,
                            expected: parent.max_lustrating_aocl_leaf_index,
                        });
                    }

                    let aocl_threshold = parent.max_lustrating_aocl_leaf_index;
                    let lustration_result =
                        self.body().transaction_kernel.verified_lustration_amount(
                            aocl_threshold,
                            consensus_rule_set.fix_lustration_double_counting(),
                        );
                    let verified_lustrated_amt = match lustration_result {
                        Ok(amount) => amount,
                        // 2.o
                        Err(TransactionLustrationError::MissingLustrationAnnouncement) => {
                            return Err(BlockValidationError::MissingLustrationAnnouncement);
                        }
                        // xxx
                        Err(_) => return Err(BlockValidationError::UnknownLustrationProblem),
                    };

                    // 2.r
                    let Some(expected_counter) =
                        parent.counter.checked_sub(&verified_lustrated_amt)
                    else {
                        let difference = parent
                            .counter
                            .to_nau()
                            .saturating_sub(verified_lustrated_amt.to_nau());
                        return Err(BlockValidationError::NegativeLustrationCounter {
                            got: NativeCurrencyAmount::from_nau(difference),
                        });
                    };

                    // I don't think this error *can* be hit without the next
                    // error also being hit. But security-in-depth!
                    // 2.s
                    if read.counter > initial_counter {
                        return Err(BlockValidationError::LustrationCounterExceedsInitialValue {
                            got: read.counter,
                            initial: initial_counter,
                        });
                    }

                    // 2.p
                    if expected_counter != read.counter {
                        return Err(BlockValidationError::BadLustrationCounter {
                            got: read.counter,
                            expected: expected_counter,
                        });
                    }
                }
            }
        }

        Ok(())
    }

    /// Validate everything about a block that can be established in isolation,
    /// without knowledge of its predecessor.
    ///
    /// This is exactly the subset of [`Self::validate`]'s rules that does not
    /// mention the previous block, and `validate` calls this function, so every
    /// block that validates in full also validates in isolation. The rules that
    /// necessarily fall outside are those comparing the block against its
    /// predecessor: its height relative to the parent's, the parent's digest,
    /// the mutator set it starts from, the difficulty, and the accumulated
    /// proof-of-work.
    ///
    /// Note in particular what this does *not* establish: that the block
    /// belongs to any chain. A block can pass here and still be unusable.
    ///
    /// Intended for judging a block before its predecessor is known.
    ///
    /// The block's proof is verified last, as that costs orders of magnitude
    /// more than everything else here put together.
    pub async fn solo_validate(
        &self,
        now: Timestamp,
        network: Network,
    ) -> Result<(), BlockValidationError> {
        self.solo_validate_without_proof(now, network)?;

        // 1.a) 1.b) 1.c) 1.d)
        self.validate_block_proof(network).await
    }

    /// Every rule of [`Self::solo_validate`] except the block's proof.
    ///
    // Split out for tests reasons.
    fn solo_validate_without_proof(
        &self,
        now: Timestamp,
        network: Network,
    ) -> Result<(), BlockValidationError> {
        let height = self.header().height;
        let consensus_rule_set = ConsensusRuleSet::infer_from(network, height);

        // 0.a) The height is implied by the block MMR accumulator, which lives
        // in the body and is therefore covered by the proof. Genesis carries no
        // leafs, and every block appends exactly its predecessor, so on a chain
        // descending from genesis the leaf count is the height. Checking it
        // pins the header's height without reference to any predecessor.
        let height_according_to_body: BlockHeight =
            self.body().block_mmr_accumulator.num_leafs().into();
        if height_according_to_body != height {
            return Err(BlockValidationError::BlockHeight);
        }

        // 0.g)
        let future_limit = now + FUTUREDATING_LIMIT;
        if self.kernel.header.timestamp >= future_limit {
            return Err(BlockValidationError::FutureDating);
        }

        // 1.e)
        if self.size() > consensus_rule_set.max_block_size() {
            return Err(BlockValidationError::MaxSize);
        }

        // 1.f)
        if consensus_rule_set.requires_version_in_pow()
            && self.header().version != self.header().pow.version_in_pow()
        {
            return Err(BlockValidationError::VersionMismatch);
        }

        // 2.f)
        let tx_timestamp = self.body().transaction_kernel.timestamp;
        let block_timestamp = self.header().timestamp;
        if tx_timestamp > block_timestamp
            || consensus_rule_set
                .transaction_backdating_threshold()
                .is_some_and(|limit| block_timestamp - tx_timestamp > limit)
        {
            return Err(BlockValidationError::TransactionTimestamp);
        }

        let block_subsidy = Self::block_subsidy(height);
        if let Some(coinbase) = self.kernel.body.transaction_kernel.coinbase {
            // 2.g)
            if coinbase > block_subsidy {
                return Err(BlockValidationError::CoinbaseTooBig);
            }

            // 2.h)
            if coinbase.is_negative() {
                return Err(BlockValidationError::NegativeCoinbase);
            }
        }

        // 2.i)
        if self.kernel.body.transaction_kernel.fee.is_negative() {
            return Err(BlockValidationError::NegativeFee);
        }

        // 2.k)
        if self.body().transaction_kernel.outputs.len() > consensus_rule_set.max_num_outputs() {
            return Err(BlockValidationError::TooManyOutputs);
        }

        // 2.l)
        if self.body().transaction_kernel.announcements.len()
            > consensus_rule_set.max_num_announcements()
        {
            return Err(BlockValidationError::TooManyAnnouncements);
        }

        // 2.a)
        let inputs = RemovalRecordList::try_unpack(
            self.body().transaction_kernel.inputs.clone(),
            consensus_rule_set.allow_big_chunks(),
        )
        .map_err(BlockValidationError::from)?;

        // 2.j)
        if inputs.len() > consensus_rule_set.max_num_inputs() {
            return Err(BlockValidationError::TooManyInputs);
        }

        // 2.c)
        let mut absolute_index_sets = inputs
            .iter()
            .map(|removal_record| removal_record.absolute_indices.to_vec())
            .collect_vec();
        absolute_index_sets.sort();
        absolute_index_sets.dedup();
        if absolute_index_sets.len() != inputs.len() {
            return Err(BlockValidationError::RemovalRecordsUniqueness);
        }

        // 2.m) only the part that reads this block's own counter. Whether the
        // counter evolved legally from the parent's cannot be judged here.
        if height >= ConsensusRuleSet::first_lustration_block(network)
            && self.header().pow.lustration_status().is_err()
        {
            return Err(BlockValidationError::BadLustrationCounterEncoding);
        }

        // 2.u)
        if consensus_rule_set.enforce_transaction_retirement() {
            if let Some(retirement) = self.body().transaction_kernel.earliest_retirement() {
                if retirement < self.header().timestamp {
                    return Err(BlockValidationError::TransactionRetired);
                }
            }
        }

        Ok(())
    }

    /// Validate the proof of a block, an that the proof relates to the expected
    /// appendices.
    pub async fn validate_block_proof(&self, network: Network) -> Result<(), BlockValidationError> {
        let required_claims = BlockAppendix::consensus_claims_without_parent(
            self.body(),
            self.header().height,
            network,
        );
        self.validate_appendix(&required_claims)?;
        self.validate_proof(network).await
    }

    /// The aggregated SWBF update claim about the block's transaction on the
    /// mutator set after its parent, as the program checks it for a parent:
    /// present, with leaf proofs reaching the floor, covering every input,
    /// committing to the inputs' index sets, and ending on the mutator set
    /// the removals leave, with its inactive SWBF peaks.
    fn validate_swbf_update_claim(
        &self,
        shape: &Claim,
        after_removals: Option<&MutatorSetAccumulator>,
        min_swbf_padded_rows: u64,
    ) -> Result<(), BlockValidationError> {
        let claim = self
            .appendix()
            .find(shape)
            .ok_or(BlockValidationError::AppendixMissingClaim)?;
        let output = ClaimOutput::try_parse(&claim.output)
            .ok_or(BlockValidationError::MutatorSetUpdateIntegrity)?;
        // 2.w)
        if output.padded_rows.value() < min_swbf_padded_rows {
            return Err(BlockValidationError::SwbfUpdateBelowWorkFloor);
        }

        // 2.x)
        let inputs = &self.body().transaction_kernel.inputs;
        if output.count != inputs.len() || output.peaks != RemovalIndexCommitment::peaks(inputs) {
            return Err(BlockValidationError::RemovalIndexCommitmentMismatch);
        }

        // 2.e)
        let Some(after_removals) = after_removals else {
            return Err(BlockValidationError::MutatorSetUpdateIntegrity);
        };
        if output.mutator_set_hash != after_removals.hash()
            || output.swbfi_peaks != after_removals.swbf_inactive.peaks()
        {
            return Err(BlockValidationError::MutatorSetUpdateIntegrity);
        }
        Ok(())
    }

    /// The appendix holds the required claims, by program, version and
    /// input, and not too many.
    fn validate_appendix(&self, required_claims: &[Claim]) -> Result<(), BlockValidationError> {
        // 1.a)
        if !required_claims
            .iter()
            .all(|claim| self.appendix().find(claim).is_some())
        {
            return Err(BlockValidationError::AppendixMissingClaim);
        }

        // 1.b)
        if self.appendix().len() > MAX_NUM_CLAIMS {
            return Err(BlockValidationError::AppendixTooLarge);
        }

        Ok(())
    }

    /// The proof is a single proof, and it verifies.
    async fn validate_proof(&self, network: Network) -> Result<(), BlockValidationError> {
        // 1.c)
        let BlockProof::SingleProof(block_proof) = &self.proof else {
            return Err(BlockValidationError::ProofQuality);
        };

        // 1.d)
        if !BlockProgram::verify(self.body(), self.appendix(), block_proof, network).await {
            return Err(BlockValidationError::ProofValidity);
        }

        Ok(())
    }

    /// indicates if a difficulty reset should be performed.
    ///
    /// Reset only occurs for network(s) that define a difficulty-reset-interval,
    /// typically testnet(s).
    ///
    /// A reset should be performed any time the interval between a block
    /// and its parent block is >= the network's reset interval.
    pub fn should_reset_difficulty(
        network: Network,
        current_block_timestamp: Timestamp,
        previous_block_timestamp: Timestamp,
    ) -> bool {
        let Some(reset_interval) = network.difficulty_reset_interval() else {
            return false;
        };
        let elapsed_interval = current_block_timestamp - previous_block_timestamp;
        elapsed_interval >= reset_interval
    }

    /// Determine whether the proof-of-work puzzle was solved correctly.
    ///
    /// Specifically, compare the hash of the current block against the
    /// required target. Depending on the consensus rule set that applies, this
    /// may be either the parent block's difficulty, or the block's own
    /// difficulty. Returns true if the target is met.
    pub fn has_proof_of_work(&self, network: Network, previous_block_header: &BlockHeader) -> bool {
        self.has_proof_of_work_against(
            network,
            previous_block_header.timestamp,
            previous_block_header.difficulty,
        )
    }

    /// Like [`Self::has_proof_of_work`], given the parent's timestamp and
    /// difficulty, all it reads of the parent's header.
    pub fn has_proof_of_work_against(
        &self,
        network: Network,
        parent_timestamp: Timestamp,
        parent_difficulty: Difficulty,
    ) -> bool {
        // enforce network difficulty-reset-interval if present. Note that *no*
        // pow checks are enforced in this case, not even Merkle authentication
        // path checks. Consequently, very little memory is required to produce
        // blocks on networks that reset difficulty.
        if Self::should_reset_difficulty(network, self.header().timestamp, parent_timestamp)
            && self.header().difficulty == network.genesis_difficulty()
        {
            return true;
        }

        // Reject values that the difficulty control mechanism can never
        // produce, rather than dividing by zero.
        if parent_difficulty < Difficulty::MINIMUM {
            return false;
        }

        let parent_threshold = parent_difficulty.target();
        if network.allows_mock_pow() && self.is_valid_mock_pow(parent_threshold) {
            return true;
        }

        let consensus_rule_set = ConsensusRuleSet::infer_from(network, self.header().height);
        self.pow_verify(parent_threshold, consensus_rule_set)
    }

    /// Whether the block's proof of work meets the difficulty dictated by its
    /// own header.
    ///
    /// If the block follows a rule set where it dictates its own threshold,
    /// this is equivalent to [`Self::has_proof_of_work`]. This is true for all
    /// blocks since the activation of [`ConsensusRuleSet::HardforkBeta`].
    ///
    /// Always returns true when the parents dictates the threshold, or on
    /// networks with non-standard proof-of-work rules.
    ///
    /// Does *not* guarantee that the block's header contains the right
    /// difficulty.
    pub fn has_own_proof_of_work(&self, network: Network) -> bool {
        let consensus_rule_set = ConsensusRuleSet::infer_from(network, self.header().height);
        if consensus_rule_set.use_parent_difficulty()
            || network.difficulty_reset_interval().is_some()
            || network.allows_mock_pow()
        {
            return true;
        }

        let difficulty = self.header().difficulty;
        difficulty >= Difficulty::MINIMUM
            && self.pow_verify(difficulty.target(), consensus_rule_set)
    }

    /// Produce the MAST authentication paths for the `pow` field on
    /// [`BlockHeader`], against the block MAST hash.
    pub fn pow_mast_paths(&self) -> PowMastPaths {
        let pow = BlockHeader::mast_path(self.header(), BlockHeaderField::Pow)
            .try_into()
            .unwrap();
        let header = BlockKernel::mast_path(&self.kernel, BlockKernelField::Header)
            .try_into()
            .unwrap();
        let kernel = Block::mast_path(self, BlockField::Kernel)
            .try_into()
            .unwrap();

        PowMastPaths {
            pow,
            header,
            kernel,
        }
    }

    /// Mock verification of Pow. Use only on networks that allow for PoW
    /// mocking. Only checks that block hash is less than target. Does not
    /// verify other aspects of PoW.
    pub fn is_valid_mock_pow(&self, target: Digest) -> bool {
        self.hash() <= target
    }

    /// Satisfy mock-PoW, meaning that only the hash needs to be lower than the
    /// threshold, does not set valid root/authentication paths of the PoW
    /// field.
    pub fn satisfy_mock_pow(
        &mut self,
        difficulty: Difficulty,
        seed: [u8; 32],
        lustration_status: Option<LustrationStatus>,
        version: BFieldElement,
    ) {
        let mut rng = StdRng::from_seed(seed);

        // Guessing loop.
        let threshold = difficulty.target();
        while !self.is_valid_mock_pow(threshold) {
            let mut pow: BlockPow = rng.random();
            if let Some(lustration_status) = lustration_status {
                pow.set_lustration_status(lustration_status);
            }

            pow.set_version_in_pow(version);

            self.set_header_pow(pow);
        }
    }

    /// Verify that block digest is less than the required threshold, and follow
    /// any other proof-of-work rules defined by the consensus rule set.
    ///
    /// Parent target is only used if the consensus rules dicate that.
    /// Otherwise, the block's own difficulty is used.
    ///
    /// Internal function. For checking if a block has sufficient proof of work,
    /// you should use [`Self::has_proof_of_work`] instead since that function
    /// automatically uses the correct consensus rule set.
    fn pow_verify(&self, parent_target: Digest, consensus_rule_set: ConsensusRuleSet) -> bool {
        let target = if consensus_rule_set.use_parent_difficulty() {
            parent_target
        } else {
            // Reject values that the difficulty control mechanism can never
            // produce, rather than dividing by zero.
            if self.header().difficulty < Difficulty::MINIMUM {
                return false;
            }

            self.header().difficulty.target()
        };
        let auth_paths = self.pow_mast_paths();
        self.header()
            .pow
            .validate(
                auth_paths,
                target,
                consensus_rule_set,
                self.header().prev_block_digest,
            )
            .is_ok()
    }

    pub fn set_header_pow(&mut self, pow: BlockPow) {
        self.kernel.header.pow = pow;
        self.unset_digest();
    }

    /// Evaluate the fork choice rule.
    ///
    /// Given two blocks, determine which one is more canonical. This function
    /// evaluates the following logic:
    ///  - if the height is different, prefer the block with more accumulated
    ///    proof-of-work;
    ///  - if the height is the same, prefer the current tip.
    ///
    /// This function assumes the blocks are valid and have the self-declared
    /// accumulated proof-of-work.
    pub fn fork_choice_rule<'a>(current_tip: &'a Self, incoming_block: &'a Self) -> &'a Self {
        let (current, incoming) = (current_tip.header(), incoming_block.header());

        // At equal height, the first-seen block is preferred. Otherwise, prefer
        // the one with most cumulative proof of work. Preferring the first seen
        // at equal heights disincentivizes selfish mining.
        let incoming_wins = current.height != incoming.height
            && incoming.cumulative_proof_of_work > current.cumulative_proof_of_work;
        if incoming_wins {
            incoming_block
        } else {
            current_tip
        }
    }

    /// Size in number of BFieldElements of the block
    // Why defined in terms of BFieldElements and not bytes? Anticipates
    // recursive block validation, where we need to test a block's size against
    // the limit. The size is easier to calculate if it relates to a block's
    // encoding on the VM, rather than its serialization as a vector of bytes.
    pub fn size(&self) -> usize {
        self.encode().len()
    }

    /// A number showing how big the guesser reward is relative to the block
    /// subsidy.  Notice that this number can exceed 1 because of transaction
    /// fees.
    ///
    /// May not be used in any consensus-related setting, as precision is lost
    /// because of the use of floats.
    pub fn relative_guesser_reward(&self) -> Result<f64, BlockValidationError> {
        let guesser_reward = self.body().total_guesser_reward()?;
        let block_subsidy = Self::block_subsidy(self.header().height);

        Ok(guesser_reward.to_nau_f64() / block_subsidy.to_nau_f64())
    }

    /// Compute the addition records that correspond to the UTXOs generated for
    /// the block's guesser
    ///
    /// The genesis block does not have this addition record.
    pub fn guesser_fee_addition_records(
        &self,
    ) -> Result<Vec<AdditionRecord>, BlockValidationError> {
        let block_hash = self.hash();
        self.kernel.guesser_fee_addition_records(block_hash)
    }

    /// Return all addition records (transaction outputs) in this block,
    /// including guesser rewards.
    pub fn all_addition_records(&self) -> Result<Vec<AdditionRecord>, BlockValidationError> {
        let block_hash = self.hash();
        self.kernel.all_addition_records(block_hash)
    }

    /// Return the mutator set update corresponding to this block, which sends
    /// the mutator set accumulator after the predecessor to the mutator set
    /// accumulator after self.
    pub fn mutator_set_update(
        &self,
        network: Network,
    ) -> Result<MutatorSetUpdate, BlockValidationError> {
        let block_hash = self.hash();
        self.kernel.mutator_set_update(block_hash, network)
    }

    /// Compute the total supply of coins that were liquid immediately after
    /// being mined.
    pub fn mined_immediately_liquid_supply(current_height: BlockHeight) -> NativeCurrencyAmount {
        Self::mined_supply(current_height).half()
    }

    /// Compute the total supply of coins that were time-locked after mining and
    /// are now (heuristically) released.
    ///
    /// The heuristic is to pretend that the blocks came in spaced apart by
    /// exactly the target block interval. This model allows us to consider as
    /// as expired the time-locks on subsidies for blocks more than one full
    /// generation (`BLOCKS_PER_GENERATION`) ago, and all other time-locks still
    /// in effect. In practice, the time-locks are released at a timestamp (not
    /// a block height) and that timestamp does not need  to coincide with
    /// exactly one full generation since the block was mined.
    pub fn mined_timelocked_and_released_supply(
        current_height: BlockHeight,
    ) -> NativeCurrencyAmount {
        let one_generation_ago =
            BlockHeight::from(current_height.value().saturating_sub(BLOCKS_PER_GENERATION));
        Self::mined_supply(one_generation_ago).half()
    }

    /// Compute the total mined money supply at a given block height, measured
    /// in number of Neptune coins.
    ///
    /// The number does not count
    ///  - the original premine,
    ///  - the claims fund or claims, and
    ///  - burns.
    ///
    /// It *does* count time-locked coins.
    ///
    /// This number is computed via arithmetic and geometric sums, implicitly
    /// assuming that the miners rationally mint the maximum allowable coinbase.
    pub fn mined_supply(current_height: BlockHeight) -> NativeCurrencyAmount {
        // The first generation is special because of the genesis block and
        // because of the skipped blocks due to reboot.
        let num_blocks_in_generation_zero =
            BLOCKS_PER_GENERATION - NUM_BLOCKS_SKIPPED_BECAUSE_REBOOT;
        if num_blocks_in_generation_zero > current_height.into() {
            // Number of blocks mined in this generation is equal to current
            // block height because the genesis block (height 0) is not mined.
            let num_mined_blocks = u64::from(current_height);
            return INITIAL_BLOCK_SUBSIDY.scalar_mul(num_mined_blocks.try_into().unwrap());
        }

        // Nothing is mined in genesis block. All other blocks in generation
        // zero did mine.
        let num_coins_mined_in_generation_zero = INITIAL_BLOCK_SUBSIDY
            .scalar_mul(u32::try_from(num_blocks_in_generation_zero).unwrap() - 1);
        let mut total = num_coins_mined_in_generation_zero;

        // Account for the blocks skipped because of the reboot. Do this by
        // offsetting the current high so that we get clean wrap arounds modulo
        // the number of blocks per generation.
        let effective_block_height: u64 = u64::from(current_height) - num_blocks_in_generation_zero;
        let current_generation = 1 + effective_block_height / BLOCKS_PER_GENERATION;
        let current_block_in_generation = (effective_block_height) % BLOCKS_PER_GENERATION;

        // Generation 40 is the first generation where precision is lost in the
        // block subsidy. From that generation onwards, the geometric sum is not
        // exact. So we use the geometric sum up until generation 39 and switch
        // to an iterative rectangular formula after that.
        let max_generation = 39;

        // In the following we need the geometric sum. The formula is
        // re-derived for your convenience here.
        // L = sum from { i = 1 } to { C-1 } of { I * B / 2^i }
        // L / 2 = B * sum from { i = 1 } to { C-1 } of { I / 2^(i+1) }
        // L / 2 = B * sum from { i = 2 } to { C } of { I / 2^i }
        // L - L / 2 = B * ( I/2 - I/2^C ) = L / 2 .
        // So L = 2 * B * (I/2 - I/2^C) .

        // Compute the total mined coins from all complete generations, except
        // 0, and up to 40, using the geometric sum with
        //  - I = INITIAL_BLOCK_SUBSIDY
        //  - B = BLOCKS_PER_GENERATION
        //  - C = current_generation.
        let mut final_block_subsidy = NativeCurrencyAmount::from_nau(
            INITIAL_BLOCK_SUBSIDY.to_nau() >> u64::min(max_generation, current_generation),
        );
        total += (INITIAL_BLOCK_SUBSIDY
            .half()
            .checked_sub(&final_block_subsidy)
            .unwrap())
        .scalar_mul(2 * u32::try_from(BLOCKS_PER_GENERATION).unwrap());

        // If we are in a generation beyond the point where precision is lost,
        // iterate over all generations between 40 and now and compute a
        // contribution per generation.
        if current_generation > max_generation {
            for _ in max_generation..current_generation {
                total +=
                    final_block_subsidy.scalar_mul(u32::try_from(BLOCKS_PER_GENERATION).unwrap());
                final_block_subsidy = final_block_subsidy.half();
            }
        }

        // Count the liquid mined coins in the current (incomplete) generation
        // using the rectangular formula.
        total +=
            final_block_subsidy.scalar_mul(u32::try_from(current_block_in_generation).unwrap() + 1);

        total
    }
}

#[cfg(any(test, feature = "test-helpers"))]
impl rand::distr::Distribution<Block> for rand::distr::StandardUniform {
    fn sample<R: rand::Rng + ?Sized>(&self, rng: &mut R) -> Block {
        use crate::transaction::validity::neptune_proof::NeptuneProof;

        let kernel = rng.random::<BlockKernel>();
        let proof = BlockProof::SingleProof(NeptuneProof::from(
            (0..10).map(|_| rng.random()).collect_vec(),
        ));
        let digest = OnceLock::new();
        Block {
            kernel,
            proof,
            digest,
        }
    }
}

#[cfg(any(test, feature = "test-helpers"))]
impl Block {
    pub fn set_proof(&mut self, proof: BlockProof) {
        self.proof = proof;
        self.unset_digest();
    }

    /// Create a block template with an invalid block proof.
    ///
    /// To be used in tests where you don't care about block validity.
    pub fn block_template_invalid_proof(
        predecessor: &Block,
        block_transaction: BlockTransaction,
        block_timestamp: Timestamp,
        override_target_block_interval: Option<Timestamp>,
        network: Network,
    ) -> Block {
        let primitive_witness =
            BlockPrimitiveWitness::new(predecessor.to_owned(), block_transaction, network);
        let target_block_interval =
            override_target_block_interval.unwrap_or(network.target_block_interval());
        Self::block_template_invalid_proof_from_witness(
            primitive_witness,
            block_timestamp,
            target_block_interval,
        )
    }

    /// Create a block template with an invalid block proof, from a block
    /// primitive witness.
    pub(crate) fn block_template_invalid_proof_from_witness(
        primitive_witness: BlockPrimitiveWitness,
        block_timestamp: Timestamp,
        target_block_interval: Timestamp,
    ) -> Block {
        let body = primitive_witness.body().to_owned();
        let header = primitive_witness.header(block_timestamp, target_block_interval);
        let proof = BlockProof::Invalid;
        let appendix = BlockAppendix::default();

        Block::new(header, body, appendix, proof)
    }
}

#[cfg(any(test, feature = "test-helpers"))]
pub const DIFFICULTY_LIMIT_FOR_TESTS: u32 = 20_000;

#[cfg(any(test, feature = "test-helpers"))]
mod test_support {
    use neptune_mutator_set::removal_record::absolute_index_set::AbsoluteIndexSet;

    use super::*;
    use crate::block::proof_of_work_puzzle::ProofOfWorkPuzzle;
    use crate::block::test_helpers::block_mmra_with_num_leafs;
    use crate::proof_abstractions::triton_vm_job_queue::vm_job_queue;
    use crate::transaction::transaction_kernel::TransactionKernelModifier;

    impl Block {
        /// Return all absolute index sets (transaction inputs) in this block.
        pub fn all_absolute_index_sets(&self) -> Vec<AbsoluteIndexSet> {
            self.body()
                .transaction_kernel
                .inputs
                .iter()
                .map(|x| x.absolute_indices)
                .collect()
        }

        pub fn fix_mutator_set_fields(&mut self, prev_block: &Block) {
            let mut msa = prev_block.mutator_set_accumulator_after().unwrap();

            let new_kernel = TransactionKernelModifier::default()
                .mutator_set_hash(msa.hash())
                .modify(self.kernel.body.transaction_kernel.clone());
            self.kernel.body.transaction_kernel = new_kernel;

            let ms_update = MutatorSetUpdate::new(
                self.body().transaction_kernel.inputs.clone(),
                self.body().transaction_kernel.outputs.clone(),
            );

            ms_update.apply_to_accumulator(&mut msa).unwrap();
            self.kernel.body.mutator_set_accumulator = msa;
            self.unset_digest();
        }

        /// Replace the transaction kernel of this block's body. Leaves the
        /// block's mutator-set fields untouched; see also
        /// [`Block::fix_mutator_set_fields`].
        pub fn set_transaction_kernel(
            &mut self,
            transaction_kernel: crate::transaction::transaction_kernel::TransactionKernel,
        ) {
            self.kernel.body.transaction_kernel = transaction_kernel;
            self.unset_digest();
        }

        pub fn set_appendix(&mut self, appendix: BlockAppendix) {
            self.kernel.appendix = appendix;
            self.unset_digest();
        }

        /// A fake genesis block with the specified height, for building a chain
        /// from there.
        ///
        /// The mutator set after it contains only the genesis outputs, so the
        /// archival mutator set is known.
        pub fn fake_genesis_at_height(network: Network, height: BlockHeight) -> Self {
            let mutator_set = Self::genesis(network)
                .body()
                .mutator_set_accumulator
                .clone();
            Self::fake_genesis_at_height_with_mutator_set(network, height, mutator_set)
        }

        /// As [`Self::fake_genesis_at_height`], with this mutator set in its
        /// body.
        pub fn fake_genesis_at_height_with_mutator_set(
            network: Network,
            height: BlockHeight,
            mutator_set: MutatorSetAccumulator,
        ) -> Self {
            let genesis = Self::genesis(network);
            let body = BlockBody::new(
                genesis.body().transaction_kernel.clone(),
                mutator_set,
                genesis.body().lock_free_mmr_accumulator.clone(),
                block_mmra_with_num_leafs(height.value(), vec![]),
            );
            let mut header = *genesis.header();
            header.height = height;
            header.difficulty = Difficulty::MINIMUM;
            if let Some(counter) = ConsensusRuleSet::lustration_counter_initial(network, height) {
                header.pow.set_lustration_status(LustrationStatus {
                    counter,
                    max_lustrating_aocl_leaf_index: body.max_aocl_leaf_index(),
                });
            }

            // A block built on a parent past activation looks for the parent's
            // claim of knowing the mutator set.
            let rules = ConsensusRuleSet::infer_from(network, height);
            let activation = ConsensusRuleSet::knows_mutator_set_activation_height(network);
            let mut claims =
                if rules.miners_must_prove_ams_knowledge(network) && height >= activation {
                    vec![KnowsMutatorSet::claim(
                        header.prev_block_digest,
                        &MutatorSetAccumulator::default(),
                        activation,
                        rules,
                    )]
                } else {
                    vec![]
                };
            if ConsensusRuleSet::miners_must_prove_extra_data_knowledge(network, height) {
                claims.push(KnowsBlockExtraData::claim(
                    header.prev_block_digest,
                    ConsensusRuleSet::knows_block_extra_data_activation_height(network),
                    rules,
                ));
            }

            Self::new(
                header,
                body,
                BlockAppendix::new(claims),
                BlockProof::Genesis,
            )
        }

        /// Name this block the network's genesis block for the rest of the
        /// process: the claims a block built on it must contain refer to it.
        pub fn name_as_genesis(&self, network: Network) {
            let mut digests = GENESIS_DIGESTS
                .get_or_init(Default::default)
                .lock()
                .unwrap();
            digests.retain(|(known, _)| *known != network);
            digests.push((network, self.hash()));
        }

        /// Produce two fake blocks, parent and child.
        pub async fn fake_block_pair_genesis_and_child_from_witness(
            primitive_witness: BlockPrimitiveWitness,
        ) -> (Block, Block) {
            let mut fake_genesis = primitive_witness.predecessor_block().to_owned();
            fake_genesis.proof = BlockProof::Genesis;
            let block_timestamp = primitive_witness.transaction().kernel.timestamp;
            let job_options =
                TritonVmProofJobOptions::default_with_network(primitive_witness.network);
            let (fake_child, _) = Self::block_template_from_block_primitive_witness(
                primitive_witness,
                block_timestamp,
                None,
                vm_job_queue(),
                job_options,
            )
            .await
            .unwrap();

            (fake_genesis, fake_child)
        }

        /// Satisfy PoW for this block. Only to be used for tests since this
        /// function cannot be cancelled. Deterministic, will always return the
        /// same solution for the same input.
        pub fn satisfy_pow(
            &mut self,
            parent_difficulty: Difficulty,
            consensus_rule_set: ConsensusRuleSet,
        ) {
            let difficulty = if consensus_rule_set.use_parent_difficulty() {
                parent_difficulty
            } else {
                self.header().difficulty
            };

            println!("Trying to guess for difficulty: {difficulty}");
            assert!(
                difficulty < Difficulty::from(DIFFICULTY_LIMIT_FOR_TESTS),
                "Don't use high difficulty in test. Got: {difficulty}"
            );

            let puzzle = ProofOfWorkPuzzle::new(self.clone(), difficulty);
            let valid_pow = puzzle.solve(consensus_rule_set);

            self.set_header_pow(valid_pow);
        }

        /// Check if PoW requirement has been fulfilled, allowing for the
        /// overriding of the consensus rule set.
        pub fn pow_verify_for_tests(
            &self,
            parent_target: Digest,
            consensus_rule_set: ConsensusRuleSet,
        ) -> bool {
            self.pow_verify(parent_target, consensus_rule_set)
        }

        #[inline]
        pub fn set_header_height(&mut self, block_height: BlockHeight) {
            self.kernel.header.height = block_height;

            self.unset_digest();
        }

        pub fn set_header_version_in_pow_only(&mut self, value: BFieldElement) {
            self.kernel.header.pow.set_version_in_pow(value);

            self.unset_digest();
        }

        pub fn set_version_in_header_only(&mut self, value: BFieldElement) {
            self.kernel.header.version = value;

            self.unset_digest();
        }
    }
}

#[cfg(any(test, feature = "test-helpers"))]
proptest::prop_compose! {
    /// Relies on the private fields hence is here for re-export via `tests::shared::strategies`.
    pub fn arbitrary_kernel() (
        header in proptest_arbitrary_interop::arb::<BlockHeader>(),
        transaction_kernel in crate::transaction::test_helpers::txkernel::default(true),
        lock_free_mmr_accumulator in proptest_arbitrary_interop::arb::<MmrAccumulator>(),
        block_mmr_accumulator in proptest_arbitrary_interop::arb::<MmrAccumulator>(),
        appendix in proptest_arbitrary_interop::arb::<BlockAppendix>(),
        mutator_set_accumulator in proptest_arbitrary_interop::arb::<MutatorSetAccumulator>(),
    ) -> Block {
        // The arbitrary block MMR accumulator's leaf count is unrelated to the
        // arbitrary header's height. Fix this discrepancy.
        let block_mmr_accumulator = test_helpers::block_mmra_with_num_leafs(
            header.height.value(),
            block_mmr_accumulator.peaks(),
        );

        Block {
            kernel: BlockKernel {
                header, body: BlockBody::new(
                    transaction_kernel,
                    mutator_set_accumulator,
                    lock_free_mmr_accumulator,
                    block_mmr_accumulator
                ),
                appendix
            },
            proof: Default::default(),
            digest: Default::default(),
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub(crate) mod tests {

    use macro_rules_attr::apply;
    use neptune_mutator_set::addition_record::AdditionRecord;
    use neptune_mutator_set::ms_membership_proof::MsMembershipProof;
    use neptune_mutator_set::removal_record::absolute_index_set::AbsoluteIndexSet;
    use neptune_mutator_set::removal_record::chunk_dictionary::ChunkDictionary;
    use neptune_mutator_set::removal_record::RemovalRecord;
    use neptune_primitives::network::Network;
    use proptest::prop_assert_eq;
    use proptest::prop_assume;
    use proptest_arbitrary_interop::arb;
    use rand::rng;
    use rand::RngExt;
    use test_strategy::proptest;

    use super::*;
    use crate::block::pow::Pow;
    use crate::block::test_helpers::invalid_empty_block;
    use crate::block::validity::knows_mutator_set::KnowsMutatorSet;
    use crate::block::validity::swbf_update::aggregation::SwbfUpdateAggregation;
    use crate::consensus_rule_set::TX_BACKDATING_LIMIT;
    use crate::proof_abstractions::test_runtime::shared_tokio_runtime;
    use crate::transaction::announcement::Announcement;
    use crate::transaction::announcement::RETIREMENT_FLAG;
    use crate::transaction::transaction_kernel::TransactionKernel;
    use crate::transaction::transaction_kernel::TransactionKernelModifier;
    use crate::transaction::validity::neptune_proof::NeptuneProof;
    use crate::type_scripts::native_currency::NativeCurrency;
    use crate::type_scripts::TypeScript;

    impl Block {
        /// Every rule of [`Block::validate`] except the block's proof, for
        /// tests on blocks without one.
        pub(crate) fn validate_without_proof(
            &self,
            previous_block: &Block,
            now: Timestamp,
            network: Network,
        ) -> Result<(), BlockValidationError> {
            let parent_mutator_set = previous_block.mutator_set_accumulator_after()?;
            let parent_info = PredecessorIsValid::new().parent_block_info(
                previous_block,
                &ConsensusRuleSet::epoch_table(network, self.header().height),
                Block::genesis_digest(network),
            );
            self.validate_except_proof(
                &parent_info,
                &parent_mutator_set,
                Some(&previous_block.body().block_mmr_accumulator),
                now,
                network,
            )
        }
    }

    #[test]
    fn all_genesis_blocks_have_unique_sender_randomnesses() {
        assert!(
            Network::all_networks()
                .map(Block::premine_sender_randomness)
                .all_unique(),
            "All genesis blocks must have unique sender randomness for the premine UTXOs",
        );
    }

    #[test]
    fn all_genesis_blocks_have_unique_mutator_set_hashes() {
        let mutator_set_hash = |network| {
            Block::genesis(network)
                .body()
                .mutator_set_accumulator
                .hash()
        };

        assert!(
            Network::all_networks().map(mutator_set_hash).all_unique(),
            "All genesis blocks must have unique MSA digests, else replay attacks are possible",
        );
    }

    #[test]
    fn genesis_block_hasnt_changed_main_net() {
        assert_eq!(
            "7962e48729acd97e08efa77b5b28d49f2dc0e5609a4f1f1affca5b4549c78e520462a7f955371386",
            Block::genesis(Network::Main).hash().to_hex()
        );
    }

    #[apply(shared_tokio_runtime)]
    async fn solo_validate_accepts_well_formed_block_up_to_its_proof() {
        let network = Network::Testnet(42);
        let genesis = Block::genesis(network);
        let block1 = invalid_empty_block(&genesis, network);
        let now = block1.header().timestamp;

        // The first check inside `validate_block_proof`, so reaching it means
        // every rule preceding the proof accepted the block.
        assert_eq!(
            Err(BlockValidationError::AppendixMissingClaim),
            block1.solo_validate(now, network).await,
            "a well-formed block must be rejected by its proof, not before"
        );
    }

    #[test]
    fn appendix_needs_the_predecessor_claim_under_epsilon() {
        let network = Network::Testnet(42);
        let genesis = Block::genesis(network);
        let mut block1 = invalid_empty_block(&genesis, network);
        let height = block1.header().height;
        assert!(ConsensusRuleSet::infer_from(network, height).requires_predecessor_claim());
        let required =
            BlockAppendix::consensus_claims_without_parent(block1.body(), height, network);
        let [transaction_claim, predecessor_shape] = required.as_slice() else {
            panic!("the transaction claim and the predecessor claim are required");
        };
        let predecessor_claim =
            PredecessorIsValid::claim_about(&genesis, block1.body().mast_hash(), network);
        assert_eq!(
            predecessor_shape.program_digest,
            predecessor_claim.program_digest
        );
        assert_eq!(predecessor_shape.input, predecessor_claim.input);

        block1.set_appendix(BlockAppendix::new(vec![transaction_claim.clone()]));
        assert_eq!(
            Err(BlockValidationError::AppendixMissingClaim),
            block1.validate_appendix(&required)
        );
        let claims = vec![transaction_claim.clone(), predecessor_claim];
        block1.set_appendix(BlockAppendix::new(claims));
        assert_eq!(Ok(()), block1.validate_appendix(&required));

        // Main net is on delta at height 1: the transaction claim suffices.
        let network = Network::Main;
        let genesis = Block::genesis(network);
        let mut block1 = invalid_empty_block(&genesis, network);
        let height = block1.header().height;
        assert!(!ConsensusRuleSet::infer_from(network, height).requires_predecessor_claim());
        let required =
            BlockAppendix::consensus_claims_without_parent(block1.body(), height, network);
        assert_eq!(1, required.len());
        block1.set_appendix(BlockAppendix::new(required.clone()));
        assert_eq!(Ok(()), block1.validate_appendix(&required));
    }

    /// The composer's claim to know the mutator set after the parent is
    /// required where the rules require it, which the mock-proof networks'
    /// do not.
    #[test]
    fn mutator_set_claim_is_required_where_rules_require_it() {
        let required_claims = |network: Network| {
            let genesis = Block::genesis(network);
            let block1 = invalid_empty_block(&genesis, network);
            let height = block1.header().height;
            let mutator_set = genesis.mutator_set_accumulator_after().unwrap();
            let sample_claim = KnowsMutatorSet::claim(
                genesis.hash(),
                &mutator_set,
                ConsensusRuleSet::knows_mutator_set_activation_height(network),
                ConsensusRuleSet::infer_from(network, height),
            );
            let required = BlockAppendix::consensus_claims(
                block1.body(),
                height,
                genesis.hash(),
                &mutator_set,
                network,
            );
            (required, sample_claim)
        };

        let (required, sample_claim) = required_claims(Network::Testnet(42));
        assert!(required.contains(&sample_claim));
        assert_eq!(4, required.len());

        let (required, sample_claim) = required_claims(Network::RegTest);
        assert!(!required.contains(&sample_claim));
        assert_eq!(3, required.len());
    }

    /// The verdict on a block spending these items, whose membership proofs
    /// are current, on a parent with this mutator set at this height.
    fn validate_spends(
        mutator_set: MutatorSetAccumulator,
        spends: Vec<(Digest, MsMembershipProof)>,
        parent_height: BlockHeight,
    ) -> Result<(), BlockValidationError> {
        use neptune_mutator_set::shared::BATCH_SIZE;

        use crate::transaction::test_helpers::make_mock_transaction_with_mutator_set_hash_and_timestamp;

        let network = Network::Main;
        let mut parent = Block::fake_genesis_at_height_with_mutator_set(
            network,
            parent_height,
            mutator_set.clone(),
        );
        // The items' index sets lie above the first window, so their
        // possible AOCL range starts a batch past leaf zero: spending
        // them calls for no lustration under this threshold.
        let counter = parent.header().pow.lustration_status().unwrap().counter;
        parent
            .kernel_mut()
            .header
            .pow
            .set_lustration_status(LustrationStatus {
                counter,
                max_lustrating_aocl_leaf_index: u64::from(BATCH_SIZE) - 1,
            });

        // The parent's guesser fee outputs follow the items; their
        // membership proofs must know.
        let mut after_parent = mutator_set;
        let mut spends = spends;
        for addition_record in parent.guesser_fee_addition_records().unwrap() {
            let items = spends.iter().map(|(item, _)| *item).collect_vec();
            MsMembershipProof::batch_update_from_addition(
                &mut spends
                    .iter_mut()
                    .map(|(_, membership_proof)| membership_proof)
                    .collect_vec(),
                &items,
                &after_parent,
                &addition_record,
            )
            .unwrap();
            after_parent.add(&addition_record);
        }
        assert_eq!(
            parent.mutator_set_accumulator_after().unwrap().hash(),
            after_parent.hash()
        );
        let inputs = spends
            .iter()
            .map(|(item, membership_proof)| after_parent.drop(*item, membership_proof))
            .collect_vec();

        let timestamp = parent.header().timestamp + Timestamp::hours(1);
        let transaction = make_mock_transaction_with_mutator_set_hash_and_timestamp(
            inputs,
            vec![],
            after_parent.hash(),
            timestamp,
        );
        let mut block = Block::block_template_invalid_proof(
            &parent,
            BlockTransaction::upgrade(transaction),
            timestamp,
            None,
            network,
        );
        block.set_appendix(BlockAppendix::new(BlockAppendix::mock_consensus_claims(
            block.body(),
            &parent,
            network,
        )));

        block.validate_without_proof(&parent, timestamp, network)
    }

    #[test]
    fn inputs_sharing_their_only_unset_index_are_accepted() {
        // Two inputs whose only unset indices coincide: each is a first spend
        // on its own, which rule 2.b and the proven rules accept, though
        // together they have no index that only one of them sets.
        use neptune_mutator_set::test_shared::two_items_sharing_their_only_unset_index;

        use crate::consensus_rule_set::BLOCK_HEIGHT_HARDFORK_DELTA_MAIN_NET;
        use crate::consensus_rule_set::BLOCK_HEIGHT_SOFTFORK_EPSILON_MAIN_NET;

        let (mutator_set, spends) =
            two_items_sharing_their_only_unset_index(&mut StdRng::seed_from_u64(0));
        for parent_height in [
            BLOCK_HEIGHT_HARDFORK_DELTA_MAIN_NET,
            BLOCK_HEIGHT_SOFTFORK_EPSILON_MAIN_NET.previous().unwrap(),
        ] {
            assert_eq!(
                Ok(()),
                validate_spends(mutator_set.clone(), spends.clone(), parent_height),
                "parent at height {parent_height}"
            );
        }
    }

    #[test]
    fn input_with_every_index_set_is_rejected() {
        // Rule 2.b: once the parent's state holds the first of two items
        // sharing their only unset index, the second has no index left to
        // set, with every other rule satisfied.
        use neptune_mutator_set::test_shared::two_items_sharing_their_only_unset_index;

        use crate::consensus_rule_set::BLOCK_HEIGHT_HARDFORK_DELTA_MAIN_NET;

        let (mut mutator_set, mut spends) =
            two_items_sharing_their_only_unset_index(&mut StdRng::seed_from_u64(0));
        let (first_item, first_membership_proof) = spends.remove(0);
        let removal_record = mutator_set.drop(first_item, &first_membership_proof);
        MsMembershipProof::batch_update_from_remove(&mut [&mut spends[0].1], &removal_record)
            .unwrap();
        mutator_set.remove(&removal_record);

        assert_eq!(
            Err(BlockValidationError::RemovalRecordsValidity),
            validate_spends(mutator_set, spends, BLOCK_HEIGHT_HARDFORK_DELTA_MAIN_NET)
        );
    }

    #[test]
    fn epsilon_claims_are_required_from_the_activation_height_on() {
        use crate::consensus_rule_set::BLOCK_HEIGHT_SOFTFORK_EPSILON_MAIN_NET;

        let network = Network::Main;
        let activation = BLOCK_HEIGHT_SOFTFORK_EPSILON_MAIN_NET;
        for (parent_height, without_epsilon_claims) in [
            (activation.checked_sub(2).unwrap(), Ok(())),
            (
                activation.previous().unwrap(),
                Err(BlockValidationError::AppendixMissingClaim),
            ),
        ] {
            let parent = Block::fake_genesis_at_height(network, parent_height);
            let block = invalid_empty_block(&parent, network);
            let now = block.header().timestamp;
            let height = block.header().height;
            let rule_set = ConsensusRuleSet::infer_from(network, height);
            let mutator_set = parent.mutator_set_accumulator_after().unwrap();
            let transaction_claim = BlockAppendix::transaction_validity_claim(
                block.body().transaction_kernel.mast_hash(),
                rule_set,
            );
            let epsilon_claims = vec![
                PredecessorIsValid::claim_about(&parent, block.body().mast_hash(), network),
                KnowsMutatorSet::claim(
                    parent.hash(),
                    &mutator_set,
                    ConsensusRuleSet::knows_mutator_set_activation_height(network),
                    rule_set,
                ),
                SwbfUpdateAggregation::root_claim_without_proofs(
                    &block.body().transaction_kernel.inputs,
                    &mutator_set,
                    rule_set.min_swbf_padded_rows(network),
                ),
            ];
            let check = |claims: Vec<Claim>| {
                let mut block = block.clone();
                block.set_appendix(BlockAppendix::new(claims));
                block.validate_without_proof(&parent, now, network)
            };

            assert_eq!(
                without_epsilon_claims,
                check(vec![transaction_claim.clone()]),
                "height {height}"
            );

            // Allow inclusion of epsilon claim before activation. Require it
            // after.
            assert_eq!(
                Ok(()),
                check([vec![transaction_claim], epsilon_claims].concat()),
                "height {height}"
            );
        }
    }

    #[test]
    fn block_extra_data_claim_is_required_from_its_activation_height_on() {
        let network = Network::Main;
        let activation = ConsensusRuleSet::knows_block_extra_data_activation_height(network);
        for (parent_height, without_extra_data_claim) in [
            (activation.checked_sub(2).unwrap(), Ok(())),
            (
                activation.previous().unwrap(),
                Err(BlockValidationError::AppendixMissingClaim),
            ),
        ] {
            let parent = Block::fake_genesis_at_height(network, parent_height);
            let block = invalid_empty_block(&parent, network);
            let now = block.header().timestamp;
            let height = block.header().height;
            let rule_set = ConsensusRuleSet::infer_from(network, height);
            let mutator_set = parent.mutator_set_accumulator_after().unwrap();
            let other_claims = vec![
                BlockAppendix::transaction_validity_claim(
                    block.body().transaction_kernel.mast_hash(),
                    rule_set,
                ),
                PredecessorIsValid::claim_about(&parent, block.body().mast_hash(), network),
                KnowsMutatorSet::claim(
                    parent.hash(),
                    &mutator_set,
                    ConsensusRuleSet::knows_mutator_set_activation_height(network),
                    rule_set,
                ),
                SwbfUpdateAggregation::root_claim_without_proofs(
                    &block.body().transaction_kernel.inputs,
                    &mutator_set,
                    rule_set.min_swbf_padded_rows(network),
                ),
            ];
            let extra_data_claim = KnowsBlockExtraData::claim(parent.hash(), activation, rule_set);
            let check = |claims: Vec<Claim>| {
                let mut block = block.clone();
                block.set_appendix(BlockAppendix::new(claims));
                block.validate_without_proof(&parent, now, network)
            };

            assert_eq!(
                without_extra_data_claim,
                check(other_claims.clone()),
                "height {height}"
            );
            assert_eq!(
                Ok(()),
                check([other_claims, vec![extra_data_claim]].concat()),
                "height {height}"
            );
        }
    }

    /// The SWBF root claim about the block's transaction on the mutator set
    /// after its parent: on the floor, covering the inputs, committing to
    /// them, ending where the removals leave the set.
    #[test]
    fn swbf_root_claim_is_checked_under_epsilon() {
        let network = Network::Testnet(42);
        let genesis = Block::genesis(network);
        let block1 = invalid_empty_block(&genesis, network);
        let height = block1.header().height;
        let floor = ConsensusRuleSet::infer_from(network, height).min_swbf_padded_rows(network);
        assert!(floor > 0);
        let mutator_set = genesis.mutator_set_accumulator_after().unwrap();
        let inputs = &block1.body().transaction_kernel.inputs;
        let after_removals = SwbfiPeaksAfterRemovals::try_apply_removals(inputs, &mutator_set);
        let required = BlockAppendix::consensus_claims(
            block1.body(),
            height,
            genesis.hash(),
            &mutator_set,
            network,
        );
        let shape = required.last().unwrap();
        let check =
            |block: &Block| block.validate_swbf_update_claim(shape, after_removals.as_ref(), floor);
        let with_claim = |claim: Claim| {
            let mut block = block1.clone();
            block.set_appendix(BlockAppendix::new(vec![claim]));
            block
        };
        let root_claim = |mutator_set: &MutatorSetAccumulator, padded_rows| {
            SwbfUpdateAggregation::root_claim_without_proofs(inputs, mutator_set, padded_rows)
        };
        let with_output = |output: &ClaimOutput| {
            let mut claim = root_claim(&mutator_set, floor);
            claim.output = output.encode();
            claim
        };
        let good = ClaimOutput::try_parse(&root_claim(&mutator_set, floor).output).unwrap();

        assert_eq!(
            Err(BlockValidationError::AppendixMissingClaim),
            check(&block1)
        );
        assert_eq!(Ok(()), check(&with_claim(root_claim(&mutator_set, floor))));
        assert_eq!(
            Err(BlockValidationError::SwbfUpdateBelowWorkFloor),
            check(&with_claim(root_claim(&mutator_set, floor - 1)))
        );
        let mut other_set = mutator_set.clone();
        other_set.aocl.append(Digest::default());
        assert_eq!(
            Err(BlockValidationError::AppendixMissingClaim),
            check(&with_claim(root_claim(&other_set, floor)))
        );
        let more_inputs = ClaimOutput {
            count: good.count + 1,
            ..good.clone()
        };
        assert_eq!(
            Err(BlockValidationError::RemovalIndexCommitmentMismatch),
            check(&with_claim(with_output(&more_inputs)))
        );
        let other_end = ClaimOutput {
            mutator_set_hash: Digest::default(),
            ..good.clone()
        };
        assert_eq!(
            Err(BlockValidationError::MutatorSetUpdateIntegrity),
            check(&with_claim(with_output(&other_end)))
        );
        let other_swbfi_peaks = ClaimOutput {
            swbfi_peaks: [good.swbfi_peaks.clone(), vec![Digest::default()]].concat(),
            ..good.clone()
        };
        assert_eq!(
            Err(BlockValidationError::MutatorSetUpdateIntegrity),
            check(&with_claim(with_output(&other_swbfi_peaks)))
        );
        let mut truncated = root_claim(&mutator_set, floor);
        truncated.output.pop();
        assert_eq!(
            Err(BlockValidationError::MutatorSetUpdateIntegrity),
            check(&with_claim(truncated))
        );
    }

    #[test]
    fn swbf_root_claim_over_a_duplicated_input_is_refused() {
        let network = Network::Testnet(42);
        let genesis = Block::genesis(network);
        let mut rng = StdRng::seed_from_u64(0);
        let mut record = || RemovalRecord {
            absolute_indices: AbsoluteIndexSet::new(std::array::from_fn(|_| {
                rng.random_range(0..u128::from(neptune_mutator_set::shared::WINDOW_SIZE))
            })),
            target_chunks: ChunkDictionary::empty(),
        };
        let (a, b) = (record(), record());
        let mut block1 = invalid_empty_block(&genesis, network);
        block1.set_transaction_kernel(
            TransactionKernelModifier::default()
                .inputs(RemovalRecordList::pack(vec![a.clone(), b.clone()], true))
                .modify(block1.body().transaction_kernel.clone()),
        );
        let height = block1.header().height;
        let floor = ConsensusRuleSet::infer_from(network, height).min_swbf_padded_rows(network);
        let mutator_set = genesis.mutator_set_accumulator_after().unwrap();
        let required = BlockAppendix::consensus_claims(
            block1.body(),
            height,
            genesis.hash(),
            &mutator_set,
            network,
        );
        let shape = required.last().unwrap();
        let claim_over = |inputs: &[RemovalRecord]| {
            let mut claim = shape.clone();
            claim.output = ClaimOutput {
                padded_rows: bfe!(floor),
                count: inputs.len(),
                mutator_set_hash: mutator_set.hash(),
                last_leaf_index: bfe!(0),
                peaks: RemovalIndexCommitment::peaks(inputs),
                swbfi_peaks: mutator_set.swbf_inactive.peaks(),
            }
            .encode();
            claim
        };
        let check = |claim: Claim| {
            let mut block = block1.clone();
            block.set_appendix(BlockAppendix::new(vec![claim]));
            block.validate_swbf_update_claim(shape, Some(&mutator_set), floor)
        };

        assert_eq!(Ok(()), check(claim_over(&[a.clone(), b])));
        assert_eq!(
            Err(BlockValidationError::RemovalIndexCommitmentMismatch),
            check(claim_over(&[a.clone(), a]))
        );
    }

    #[apply(shared_tokio_runtime)]
    async fn solo_validate_rejects_height_disagreeing_with_block_mmr() {
        let network = Network::Testnet(42);
        let genesis = Block::genesis(network);
        let block1 = invalid_empty_block(&genesis, network);
        let now = block1.header().timestamp;

        for wrong_num_leafs in [0, 2, 17] {
            let body = block1.body();
            let mut wrong = block1.clone();
            wrong.kernel.body = BlockBody::new(
                body.transaction_kernel().to_owned(),
                body.mutator_set_accumulator.clone(),
                body.lock_free_mmr_accumulator.clone(),
                test_helpers::block_mmra_with_num_leafs(
                    wrong_num_leafs,
                    body.block_mmr_accumulator.peaks(),
                ),
            );
            wrong.unset_digest();

            assert_eq!(
                Err(BlockValidationError::BlockHeight),
                wrong.solo_validate(now, network).await,
            );
        }
    }

    /// A timestamp moved far enough ahead is caught without a predecessor.
    #[apply(shared_tokio_runtime)]
    async fn solo_validate_rejects_future_dated_block() {
        let network = Network::Testnet(42);
        let genesis = Block::genesis(network);
        let block1 = invalid_empty_block(&genesis, network);
        let now = block1.header().timestamp - FUTUREDATING_LIMIT - Timestamp::seconds(1);

        assert_eq!(
            Err(BlockValidationError::FutureDating),
            block1.solo_validate(now, network).await
        );
    }

    fn block_with_announcements(block: &Block, announcements: Vec<Announcement>) -> Block {
        let transaction_kernel = TransactionKernelModifier::default()
            .announcements(announcements)
            .modify(block.body().transaction_kernel.clone());
        let body = BlockBody::new(
            transaction_kernel,
            block.body().mutator_set_accumulator.clone(),
            block.body().lock_free_mmr_accumulator.clone(),
            block.body().block_mmr_accumulator.clone(),
        );

        Block::new(
            *block.header(),
            body,
            block.appendix().clone(),
            block.proof.clone(),
        )
    }

    fn with_header_timestamp(block: &Block, timestamp: Timestamp) -> Block {
        let mut header = *block.header();
        header.timestamp = timestamp;

        Block::new(
            header,
            block.body().to_owned(),
            block.appendix().clone(),
            block.proof.clone(),
        )
    }

    #[test]
    fn solo_validate_rejects_block_whose_transaction_retired_before_the_block_timestamp() {
        let network = Network::Testnet(42);
        let block1 = invalid_empty_block(&Block::genesis(network), network);
        let now = block1.header().timestamp;
        let retired = block1.header().timestamp - Timestamp::millis(1);
        let block1 = block_with_announcements(&block1, vec![Announcement::retirement(retired)]);

        assert_eq!(
            Err(BlockValidationError::TransactionRetired),
            block1.solo_validate_without_proof(now, network)
        );
    }

    #[test]
    fn solo_validate_rejects_retirement_passed_by_the_block_but_not_by_its_transaction() {
        let network = Network::Testnet(42);
        let block1 = invalid_empty_block(&Block::genesis(network), network);

        // The transaction predates its retirement, so the rule read against
        // the transaction's own timestamp would accept.
        let tx_timestamp = block1.body().transaction_kernel.timestamp;
        let retirement = tx_timestamp + Timestamp::minutes(1);
        let block_timestamp = tx_timestamp + Timestamp::hours(1);

        // Within the backdating limit, so the block is not rejected by 2.f
        // before 2.u is ever reached.
        assert!(block_timestamp - tx_timestamp < TX_BACKDATING_LIMIT);

        let block1 = block_with_announcements(&block1, vec![Announcement::retirement(retirement)]);
        let block1 = with_header_timestamp(&block1, block_timestamp);

        assert_eq!(
            Err(BlockValidationError::TransactionRetired),
            block1.solo_validate_without_proof(block_timestamp, network)
        );
    }

    #[test]
    fn solo_validate_accepts_block_whose_transaction_retires_exactly_at_the_block_timestamp() {
        let network = Network::Testnet(42);
        let block1 = invalid_empty_block(&Block::genesis(network), network);
        let now = block1.header().timestamp;
        let retirement = block1.header().timestamp;
        let block1 = block_with_announcements(&block1, vec![Announcement::retirement(retirement)]);

        assert!(block1.solo_validate_without_proof(now, network).is_ok());
    }

    #[test]
    fn solo_validate_accepts_block_whose_transaction_retires_after_the_block_timestamp() {
        let network = Network::Testnet(42);
        let block1 = invalid_empty_block(&Block::genesis(network), network);
        let now = block1.header().timestamp;
        let retirement = block1.header().timestamp + Timestamp::millis(1);
        let block1 = block_with_announcements(&block1, vec![Announcement::retirement(retirement)]);

        assert!(block1.solo_validate_without_proof(now, network).is_ok());
    }

    #[test]
    fn solo_validate_rejects_block_where_only_the_earliest_of_many_retirements_has_passed() {
        let network = Network::Testnet(42);
        let block1 = invalid_empty_block(&Block::genesis(network), network);
        let now = block1.header().timestamp;
        let block_timestamp = block1.header().timestamp;
        let announcements = vec![
            Announcement::retirement(block_timestamp + Timestamp::hours(1)),
            Announcement::retirement(block_timestamp - Timestamp::millis(1)),
            Announcement::retirement(block_timestamp + Timestamp::days(1)),
        ];
        let block1 = block_with_announcements(&block1, announcements);

        assert_eq!(
            Err(BlockValidationError::TransactionRetired),
            block1.solo_validate_without_proof(now, network)
        );
    }

    #[test]
    fn solo_validate_accepts_passed_retirement_timestamp_in_announcement_lacking_the_flags() {
        let network = Network::Testnet(42);
        let block1 = invalid_empty_block(&Block::genesis(network), network);
        let now = block1.header().timestamp;
        let retired = block1.header().timestamp - Timestamp::millis(1);
        let not_a_retirement =
            Announcement::new(vec![RETIREMENT_FLAG[1], RETIREMENT_FLAG[0], retired.0]);
        let block1 = block_with_announcements(&block1, vec![not_a_retirement]);

        assert!(block1.solo_validate_without_proof(now, network).is_ok());
    }

    #[test]
    fn solo_validate_ignores_passed_retirement_in_block_predating_hardfork_delta() {
        let network = Network::Main;
        let block1 = invalid_empty_block(&Block::genesis(network), network);
        assert_ne!(
            ConsensusRuleSet::HardforkDelta,
            ConsensusRuleSet::infer_from(network, block1.header().height)
        );

        let now = block1.header().timestamp;
        let retired = block1.header().timestamp - Timestamp::millis(1);
        let block1 = block_with_announcements(&block1, vec![Announcement::retirement(retired)]);

        assert!(block1.solo_validate_without_proof(now, network).is_ok());
    }

    /// Negative tests for [`Block::solo_validate`]: one per rule by which it
    /// can reject a block. Each starts from a block that would otherwise be
    /// rejected only by its proof, so that the rule named is the rule
    /// observed.
    mod negative_validity {
        use super::*;

        #[proptest(cases = 5, async = "tokio")]
        async fn helper_yields_block_rejected_only_by_its_proof(
            #[strategy(arbitrary_kernel())] block: Block,
        ) {
            let (block, now) = block_rejected_only_by_its_proof(block);

            prop_assert_eq!(
                Err(BlockValidationError::AppendixMissingClaim),
                block.solo_validate(now, Network::Main).await,
                "the first check inside `validate_block_proof`, so every earlier rule passed"
            );
        }

        #[proptest(cases = 5, async = "tokio")]
        async fn block_with_unpackable_inputs_fails_2a(
            #[strategy(arbitrary_kernel())] arbitrary_block: Block,
        ) {
            let (block, now) = block_rejected_only_by_its_proof(arbitrary_block.clone());

            // The arbitrary block's own inputs, which are not a packed list.
            let unpackable = arbitrary_block.body().transaction_kernel.inputs.clone();
            prop_assume!(RemovalRecordList::try_unpack(unpackable.clone(), true).is_err());
            let block = block_with_inputs(block, unpackable);

            prop_assert_eq!(
                Err(BlockValidationError::RemovalRecordsUnpackFailure),
                block.solo_validate(now, Network::Main).await
            );
        }

        #[proptest(cases = 5, async = "tokio")]
        async fn block_with_duplicate_removal_records_fails_2c(
            #[strategy(arbitrary_kernel())] arbitrary_block: Block,
            #[strategy(arb())] absolute_indices: AbsoluteIndexSet,
        ) {
            let (block, now) = block_rejected_only_by_its_proof(arbitrary_block);

            let removal_record = RemovalRecord {
                absolute_indices,
                target_chunks: ChunkDictionary::empty(),
            };
            let duplicated =
                RemovalRecordList::pack(vec![removal_record.clone(), removal_record], true);
            prop_assume!(RemovalRecordList::try_unpack(duplicated.clone(), true).is_ok());
            let block = block_with_inputs(block, duplicated);

            prop_assert_eq!(
                Err(BlockValidationError::RemovalRecordsUniqueness),
                block.solo_validate(now, Network::Main).await
            );
        }

        #[proptest(cases = 5, async = "tokio")]
        async fn block_with_too_many_outputs_fails_2k(
            #[strategy(arbitrary_kernel())] arbitrary_block: Block,
        ) {
            let (block, now) = block_rejected_only_by_its_proof(arbitrary_block);
            let network = Network::Main;
            let consensus_rule_set = ConsensusRuleSet::infer_from(network, block.header().height);
            let too_many = consensus_rule_set.max_num_outputs() + 1;

            let transaction_kernel = TransactionKernelModifier::default()
                .outputs(vec![AdditionRecord::new(Digest::default()); too_many])
                .modify(block.body().transaction_kernel.clone());
            let block = block_with_transaction_kernel(block, transaction_kernel);

            prop_assert_eq!(
                Err(BlockValidationError::TooManyOutputs),
                block.solo_validate(now, network).await
            );
        }

        #[proptest(cases = 5, async = "tokio")]
        async fn block_with_too_many_announcements_fails_2l(
            #[strategy(arbitrary_kernel())] arbitrary_block: Block,
        ) {
            let (block, now) = block_rejected_only_by_its_proof(arbitrary_block);
            let network = Network::Main;
            let consensus_rule_set = ConsensusRuleSet::infer_from(network, block.header().height);
            let too_many = consensus_rule_set.max_num_announcements() + 1;

            let transaction_kernel = TransactionKernelModifier::default()
                .announcements(vec![Announcement::new(vec![]); too_many])
                .modify(block.body().transaction_kernel.clone());
            let block = block_with_transaction_kernel(block, transaction_kernel);

            prop_assert_eq!(
                Err(BlockValidationError::TooManyAnnouncements),
                block.solo_validate(now, network).await
            );
        }

        #[proptest(cases = 3, async = "tokio")]
        async fn block_with_invalid_proof_fails_1d(
            #[strategy(arbitrary_kernel())] arbitrary_block: Block,
        ) {
            let (block, now) = block_rejected_only_by_its_proof(arbitrary_block);
            let network = Network::Main;

            // Give the block the appendix its body calls for, so that validation
            // gets past 1.a and reaches the proof itself, then hand it a bad
            // proof.
            let claims = BlockAppendix::consensus_claims_without_parent(
                block.body(),
                block.header().height,
                network,
            );
            let block = Block::new(
                *block.header(),
                block.body().to_owned(),
                BlockAppendix::new(claims),
                BlockProof::SingleProof(NeptuneProof::invalid()),
            );

            prop_assert_eq!(
                Err(BlockValidationError::ProofValidity),
                block.solo_validate(now, network).await
            );
        }

        #[proptest(cases = 1, async = "tokio")]
        async fn block_with_too_many_inputs_fails_2j(
            #[strategy(arbitrary_kernel())] arbitrary_block: Block,
            #[strategy(arb())] absolute_indices: AbsoluteIndexSet,
        ) {
            let (block, now) = block_rejected_only_by_its_proof(arbitrary_block);
            let network = Network::Main;
            let consensus_rule_set = ConsensusRuleSet::infer_from(network, block.header().height);

            // Identical records, so the list packs; the count is what is under
            // test, and it is checked before the duplicates are.
            let removal_record = RemovalRecord {
                absolute_indices,
                target_chunks: ChunkDictionary::empty(),
            };
            let too_many = consensus_rule_set.max_num_inputs() + 1;
            let inputs = RemovalRecordList::pack(vec![removal_record; too_many], true);
            prop_assume!(RemovalRecordList::try_unpack(inputs.clone(), true).is_ok());
            let block = block_with_inputs(block, inputs);

            prop_assert_eq!(
                Err(BlockValidationError::TooManyInputs),
                block.solo_validate(now, network).await
            );
        }

        /// A block reaching the end of [`Block::solo_validate`], i.e. rejected only
        /// by its proof.
        fn block_rejected_only_by_its_proof(block: Block) -> (Block, Timestamp) {
            let header = *block.header();
            let transaction_kernel = TransactionKernelModifier::default()
                .timestamp(header.timestamp)
                .coinbase(None)
                .inputs(RemovalRecordList::pack(vec![], true))
                .modify(block.body().transaction_kernel.clone());
            let body = BlockBody::new(
                transaction_kernel,
                block.body().mutator_set_accumulator.clone(),
                block.body().lock_free_mmr_accumulator.clone(),
                block.body().block_mmr_accumulator.clone(),
            );
            let mut block = Block::new(header, body, block.appendix().clone(), block.proof.clone());
            block.set_header_version(header.version);

            (block, header.timestamp)
        }

        /// Replace a block's inputs, leaving everything else alone.
        fn block_with_inputs(block: Block, inputs: Vec<RemovalRecord>) -> Block {
            let transaction_kernel = TransactionKernelModifier::default()
                .inputs(inputs)
                .modify(block.body().transaction_kernel.clone());

            block_with_transaction_kernel(block, transaction_kernel)
        }

        /// Replace a block's transaction kernel, leaving everything else alone.
        fn block_with_transaction_kernel(
            block: Block,
            transaction_kernel: TransactionKernel,
        ) -> Block {
            let body = BlockBody::new(
                transaction_kernel,
                block.body().mutator_set_accumulator.clone(),
                block.body().lock_free_mmr_accumulator.clone(),
                block.body().block_mmr_accumulator.clone(),
            );

            Block::new(
                *block.header(),
                body,
                block.appendix().clone(),
                block.proof.clone(),
            )
        }
    }

    #[test]
    fn genesis_block_hasnt_changed_testnet_0() {
        assert_eq!(
            "bb1fa49a35a294dd2c09811c648c4d76f6ea17acc61fe7a6f1c3c8d81c967bc68e7cdb41f472544e",
            Block::genesis(Network::Testnet(0)).hash().to_hex()
        );
    }

    #[test]
    fn pow_verify_rejects_difficulty_below_minimum() {
        let network = Network::Testnet(42);
        let genesis = Block::genesis(network);
        let parent_target = genesis.header().difficulty.target();

        // `Difficulty`'s derived decoders build the value field-by-field,
        // without going through the constructor that enforces the minimum. A
        // peer can therefore put any value on the wire, including zero.
        let encoding_len = Difficulty::MINIMUM.encode().len();
        let zero_difficulty =
            *Difficulty::decode(&vec![BFieldElement::new(0); encoding_len]).unwrap();
        assert!(
            zero_difficulty < Difficulty::MINIMUM,
            "test assumption: decoding bypasses the minimum difficulty"
        );

        for consensus_rule_set in [
            ConsensusRuleSet::HardforkBeta,
            ConsensusRuleSet::HardforkGamma,
        ] {
            assert!(
                !consensus_rule_set.use_parent_difficulty(),
                "test assumption: {consensus_rule_set} must use the block's own difficulty"
            );

            let mut block = invalid_empty_block(&genesis, network);
            block.kernel.header.difficulty = zero_difficulty;
            block.unset_digest();

            assert!(
                !block.pow_verify(parent_target, consensus_rule_set),
                "block with zero difficulty must be rejected, not panicked on, \
                 under {consensus_rule_set}"
            );
        }
    }

    #[test]
    fn own_proof_of_work_is_checked_where_the_block_dictates_its_threshold() {
        use crate::consensus_rule_set::BLOCK_HEIGHT_HARDFORK_DELTA_MAIN_NET;

        let network = Network::Main;
        let genesis = Block::genesis(network);
        let mut block = invalid_empty_block(&genesis, network);
        block.set_header_height(BLOCK_HEIGHT_HARDFORK_DELTA_MAIN_NET);
        block.set_difficulty_related_fields(block.header().timestamp, Difficulty::MINIMUM, None);
        assert!(!block.has_own_proof_of_work(network));

        block.satisfy_pow(Difficulty::MINIMUM, ConsensusRuleSet::HardforkDelta);
        assert!(block.has_own_proof_of_work(network));
    }

    #[test]
    fn has_proof_of_work_rejects_parent_difficulty_below_minimum() {
        let network = Network::Testnet(42);
        let genesis = Block::genesis(network);
        assert!(
            network.difficulty_reset_interval().is_none(),
            "test assumption: no difficulty reset, so the parent's target is computed"
        );

        // `Difficulty`'s derived decoders build the value field-by-field,
        // without going through the constructor that enforces the minimum.
        let encoding_len = Difficulty::MINIMUM.encode().len();
        let zero_difficulty =
            *Difficulty::decode(&vec![BFieldElement::new(0); encoding_len]).unwrap();
        assert!(
            zero_difficulty < Difficulty::MINIMUM,
            "test assumption: decoding bypasses the minimum difficulty"
        );

        let mut parent_header = genesis.header().to_owned();
        parent_header.difficulty = zero_difficulty;

        let block = invalid_empty_block(&genesis, network);
        assert!(!block.has_proof_of_work(network, &parent_header),);
    }

    #[test]
    fn guess_nonce_happy_path() {
        let network = Network::Testnet(42);
        let genesis = Block::genesis(network);
        let parent_target = genesis.header().difficulty.target();

        // Only loop over non-memory hard PoW algorithms since the memory-hard
        // are too expensive for tests.
        for consensus_rule_set in [
            ConsensusRuleSet::HardforkBeta,
            ConsensusRuleSet::HardforkGamma,
            ConsensusRuleSet::HardforkDelta,
            ConsensusRuleSet::SoftforkEpsilon,
        ] {
            let mut invalid_block = invalid_empty_block(&genesis, network);
            let mast_auth_paths = invalid_block.pow_mast_paths();
            let target = if consensus_rule_set.use_parent_difficulty() {
                parent_target
            } else {
                invalid_block.header().difficulty.target()
            };
            let mut rng = rng();

            let version = invalid_block.header().version;

            let valid_pow = loop {
                if let Some(valid_pow) =
                    Pow::guess(&mast_auth_paths, rng.random(), target, None, Some(version))
                {
                    break valid_pow;
                }
            };

            assert!(
                !invalid_block.pow_verify(parent_target, consensus_rule_set),
                "Pow verification must fail prior to setting PoW"
            );
            invalid_block.set_header_pow(valid_pow);
            assert!(
                invalid_block.pow_verify(parent_target, consensus_rule_set,),
                "pow for {consensus_rule_set} rules must be satisfied after correct guess"
            );
        }
    }

    #[test]
    fn halving_happens_when_expected() {
        // 1st halving should happen at block height `BLOCKS_PER_GENERATION` =
        // 160.815, minus `NUM_BLOCKS_SKIPPED_BECAUSE_REBOOT` = 21310. So at
        // block height 139505, with that block being the first to have half the
        // block subsidy of the initial block subsidy. The first block to have a
        // quarter of the initial block subsidy should be of height 300320 =
        // `2 * BLOCKS_PER_GENERATION - NUM_BLOCKS_SKIPPED_BECAUSE_REBOOT`.
        assert_eq!(INITIAL_BLOCK_SUBSIDY, Block::block_subsidy(bfe!(2).into()));
        assert_eq!(
            INITIAL_BLOCK_SUBSIDY,
            Block::block_subsidy(bfe!(100_000).into())
        );
        assert_eq!(
            INITIAL_BLOCK_SUBSIDY,
            Block::block_subsidy(bfe!(130_000).into())
        );
        assert_eq!(
            INITIAL_BLOCK_SUBSIDY,
            Block::block_subsidy(bfe!(139_503).into())
        );
        assert_eq!(
            INITIAL_BLOCK_SUBSIDY,
            Block::block_subsidy(bfe!(139_504).into())
        );
        assert_eq!(
            INITIAL_BLOCK_SUBSIDY.half(),
            Block::block_subsidy(bfe!(139_505).into())
        );
        assert_eq!(
            INITIAL_BLOCK_SUBSIDY.half(),
            Block::block_subsidy(bfe!(139_506).into())
        );
        assert_eq!(
            INITIAL_BLOCK_SUBSIDY.half(),
            Block::block_subsidy(bfe!(300_319).into())
        );
        assert_eq!(
            INITIAL_BLOCK_SUBSIDY.half().half(),
            Block::block_subsidy(bfe!(300_320).into())
        );
        assert_eq!(
            INITIAL_BLOCK_SUBSIDY.half().half(),
            Block::block_subsidy(bfe!(300_321).into())
        );
    }

    proptest::proptest! {
        #[test]
        fn block_subsidy_calculation_terminates(height_arb in arb::<BFieldElement>()) {
            Block::block_subsidy(BFieldElement::MAX.into());

            Block::block_subsidy(height_arb.into());
        }
    }

    #[test]
    fn block_subsidy_generation_0() {
        let block_height_generation_0 = 199u64.into();
        assert_eq!(
            NativeCurrencyAmount::coins(128),
            Block::block_subsidy(block_height_generation_0)
        );
    }

    #[test]
    fn observed_total_mining_reward_matches_block_subsidy() {
        // Data read from a node composing and guessing on test net. It
        // composed and guessed block number #115 and got four UTXOs, where the
        // native currency type script recorded these states. Those states must
        // sum to the total block subsidy for generation 0, 128 coins. This
        // were the recorded states for block
        // a1cd0ea9103c19444dd0342e7c772b0a02ed610b71a73ea37e4fe48357c619bb4fa0c3e866000000
        let state0 = [0u64, 980281920, 2521720867, 1615].map(BFieldElement::new);
        let state1 = [0u64, 980281920, 2521720867, 1615].map(BFieldElement::new);
        let state2 = [0u64, 981467136, 2521720867, 1615].map(BFieldElement::new);
        let state3 = [0u64, 981467136, 2521720867, 1615].map(BFieldElement::new);

        let mut total_amount = NativeCurrencyAmount::zero();
        for state in [state0, state1, state2, state3] {
            total_amount += *NativeCurrency.try_decode_state(&state).unwrap();
        }

        assert_eq!(NativeCurrencyAmount::coins(128), total_amount);
    }

    #[test]
    fn difficulty_to_threshold_test() {
        // Verify that a difficulty of 2 accepts half of the digests
        let difficulty: u32 = 2;
        let difficulty_u32s = Difficulty::from(difficulty);
        let threshold_for_difficulty_two: Digest = difficulty_u32s.target();

        for elem in threshold_for_difficulty_two.values() {
            assert_eq!(BFieldElement::MAX / u64::from(difficulty), elem.value());
        }

        // Verify that a difficulty of BFieldElement::MAX accepts all digests where the
        // last BFieldElement is zero
        let some_difficulty = Difficulty::new([1, u32::MAX, 0, 0, 0]);
        let some_threshold_actual: Digest = some_difficulty.target();

        let bfe_max_elem = BFieldElement::new(BFieldElement::MAX);
        let some_threshold_expected = Digest::new([
            bfe_max_elem,
            bfe_max_elem,
            bfe_max_elem,
            bfe_max_elem,
            BFieldElement::zero(),
        ]);

        assert_eq!(0u64, some_threshold_actual.values()[4].value());
        assert_eq!(some_threshold_actual, some_threshold_expected);
        assert_eq!(bfe_max_elem, some_threshold_actual.values()[3]);
    }

    /// This module has tests that verify a block's digest
    /// is always in a correct state.
    ///
    /// All operations that create or modify a Block should
    /// have a test here.
    mod digest_encapsulation {

        use super::*;
        use crate::transaction::validity::neptune_proof::NeptuneProof;

        // test: verify clone + modify does not change original.
        //
        // note: a naive impl that derives `Clone` on `Block` containing
        //       `Arc<Mutex<Option<Digest>>>` would link the digest in the clone
        #[test]
        fn clone_and_modify() {
            let gblock = Block::genesis(Network::RegTest);
            let g_hash = gblock.hash();

            let mut g2 = gblock.clone();
            assert_eq!(gblock.hash(), g_hash);
            assert_eq!(gblock.hash(), g2.hash());

            g2.set_header_pow(Default::default());
            assert_ne!(gblock.hash(), g2.hash());
            assert_eq!(gblock.hash(), g_hash);
        }

        // test: verify digest is correct after Block::new().
        #[test]
        fn new() {
            let gblock = Block::genesis(Network::RegTest);
            let g2 = gblock.clone();

            let block = Block::new(
                g2.kernel.header,
                g2.kernel.body,
                g2.kernel.appendix,
                g2.proof,
            );
            assert_eq!(gblock.hash(), block.hash());
        }

        #[test]
        fn hash_depends_on_proof() {
            let network = Network::Main;
            let mut block = invalid_empty_block(&Block::genesis(network), network);
            let original_hash = block.hash();
            block.set_proof(BlockProof::SingleProof(NeptuneProof::invalid_with_size(65)));
            assert_ne!(original_hash, block.hash());
        }

        // test: verify digest changes after pow is updated.
        #[test]
        fn set_header_pow() {
            let gblock = Block::genesis(Network::RegTest);
            let mut rng = rand::rng();

            let mut new_block = gblock.clone();
            new_block.set_header_pow(rng.random());
            assert_ne!(gblock.hash(), new_block.hash());
        }

        // test: verify digest is correct after deserializing
        #[test]
        fn deserialize() {
            let gblock = Block::genesis(Network::RegTest);

            let bytes = bincode::serialize(&gblock).unwrap();
            let block: Block = bincode::deserialize(&bytes).unwrap();

            assert_eq!(gblock.hash(), block.hash());
        }

        // test: verify block digest matches after BFieldCodec encode+decode
        //       round trip.
        #[test]
        fn bfieldcodec_encode_and_decode() {
            let gblock = Block::genesis(Network::RegTest);

            let encoded: Vec<BFieldElement> = gblock.encode();
            let decoded: Block = *Block::decode(&encoded).unwrap();

            assert_eq!(gblock, decoded);
            assert_eq!(gblock.hash(), decoded.hash());
        }
    }

    mod currency_supply {
        use proptest::prop_assert_eq;
        use test_strategy::proptest;

        use super::*;

        /// Compute the liquid mined money supply at a given block height,
        /// measured in number of Neptune coins. This is a slow, but explicit,
        /// algorithm for computing (hopefully) the same result as
        /// [`Block::mined_supply`]. That's "hopefully" because this
        /// method is what that faster one is being tested against.
        pub(crate) fn mined_supply_slow(current_height: BlockHeight) -> NativeCurrencyAmount {
            // Nothing is mined in genesis block.
            let mut total = NativeCurrencyAmount::coins(0);

            // For all blocks until and including now (but skipping the genesis)
            // block, add the block subsidy.
            let mut last_generation = BlockHeight::genesis().get_generation();
            for height in 1_u64..=current_height.into() {
                if BlockHeight::from(height).get_generation() != last_generation {
                    last_generation = BlockHeight::from(height).get_generation();
                }
                total += Block::block_subsidy(height.into());
            }

            total
        }

        #[proptest(cases = 4)]
        fn fast_and_slow_methods_for_supply_agree_prop(
            #[strategy(0u64..=20584320)] current_block_height: u64,
        ) {
            prop_assert_eq!(
                Block::mined_supply(current_block_height.into()).to_nau(),
                mined_supply_slow(current_block_height.into()).to_nau()
            );
        }

        #[test]
        fn fast_and_slow_methods_for_supply_agree_unit() {
            for current_block_height in [
                1395, 13950, 80827, 139505, 6057182, 7957182, 209766, 220232, 300320, 20584320,
            ] {
                println!("testing current block height {current_block_height} ...");
                assert_eq!(
                    Block::mined_supply(current_block_height.into()).to_nau(),
                    mined_supply_slow(current_block_height.into()).to_nau()
                );
            }
        }

        #[test]
        fn mined_supply_has_sane_limit() {
            let claims_pool = INITIAL_BLOCK_SUBSIDY
                .scalar_mul(u32::try_from(NUM_BLOCKS_SKIPPED_BECAUSE_REBOOT).unwrap());
            let premine_max_size = PREMINE_MAX_SIZE;

            let very_far_future = BLOCKS_PER_GENERATION * 128;
            let total_mined = mined_supply_slow(very_far_future.into());

            assert!(
                (total_mined + premine_max_size + claims_pool)
                    <= NativeCurrencyAmount::coins(42000000)
            );

            // total: 41999999.9999999999999999999999985124612500
            println!(
                "total: {}",
                (total_mined + premine_max_size + claims_pool).display_lossless()
            );

            assert_eq!(
                (total_mined + premine_max_size + claims_pool).display_n_decimals(20),
                NativeCurrencyAmount::coins(42000000).display_n_decimals(20),
                "total mined: {}\npremine max size: {}\nclaims pool: {}\nsum is {}",
                total_mined.display_n_decimals(20),
                premine_max_size.display_n_decimals(20),
                claims_pool.display_n_decimals(20),
                (total_mined + premine_max_size + claims_pool).display_n_decimals(20)
            );
        }
    }
}
