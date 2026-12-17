//! Proving the wallet's transactions and submitting them to the node.
//!
//! The wallet proves a transaction itself, through the chain pipeline: `Forge`
//! makes one proof of the whole primitive witness, and `Fix` turns it into the
//! single proof that a block needs. No one else has to raise anything.
//!
//! A node admits a transaction only if its mutator set is that of one of the
//! last few blocks. If more blocks arrive while the wallet proves, it brings the
//! transaction up to the tip with `Advance` before it fixes it. Once the
//! transaction is in the node's mempool, the node keeps it up to date.

use std::fmt;

use neptune_consensus::block::mutator_set_update::MutatorSetCatchUp;
use neptune_consensus::chaintx::forge::forge;
use neptune_consensus::chaintx::link_kernel::LinkKernel;
use neptune_consensus::chaintx::link_primitive_witness::LinkPrimitiveWitness;
use neptune_consensus::consensus_rule_set::ConsensusRuleSet;
use neptune_consensus::proof_abstractions::error::CreateProofError;
use neptune_consensus::proof_abstractions::tasm::program::TritonProgram;
use neptune_consensus::proof_abstractions::tasm::program::TritonVmProofJobOptions;
use neptune_consensus::proof_abstractions::tasm::prover_job::ProverJobSettings;
use neptune_consensus::proof_abstractions::triton_vm_env_vars::TritonVmEnvVars;
use neptune_consensus::proof_abstractions::triton_vm_job_queue::vm_job_queue;
use neptune_consensus::proof_abstractions::triton_vm_job_queue::TritonVmJobPriority;
use neptune_consensus::proof_abstractions::tx_proving_capability::TxProvingCapability;
use neptune_consensus::transaction::primitive_witness::PrimitiveWitness;
use neptune_consensus::transaction::transaction_proof::TransactionProofType;
use neptune_consensus::transaction::validity::single_proof::fix_link_tx;
use neptune_consensus::transaction::validity::single_proof::SingleProof;
use neptune_consensus::transaction::Transaction;
use neptune_mutator_set::mutator_set_accumulator::MutatorSetAccumulator;
use neptune_mutator_set::removal_record::absolute_index_set::AbsoluteIndexSet;
use neptune_primitives::block_height::BlockHeight;
use neptune_primitives::network::Network;
use neptune_primitives::timestamp::Timestamp;
use neptune_rpc_api::api::rpc::RpcApi;
use neptune_rpc_api::api::rpc::RpcError;
use neptune_rpc_api::api::rpc::SubmitTransactionError;
use tasm_lib::prelude::Digest;
use tasm_lib::prelude::Tip5;
use tasm_lib::twenty_first::prelude::Mmr;

use super::state::WalletState;
use crate::driver::Chain;
use crate::driver::ChainError;
use crate::driver::RpcChain;

/// How many blocks behind the tip a transaction may be for a node to admit it.
#[cfg(test)]
const MAX_LAG_AT_ADMISSION: usize = 3;

/// How many blocks behind the tip a transaction may be when the wallet starts
/// to fix it. Two more may then arrive before it is submitted.
const MAX_LAG_AT_FIX: usize = 1;

/// How long before its retirement a node still admits a transaction.
const ADMISSION_RETIREMENT_MARGIN: Timestamp = Timestamp::minutes(245);

/// Why a transaction could not be proven.
#[derive(Debug)]
pub enum ProveError {
    /// The consensus rules at the tip have no chain pipeline.
    NotActive,

    /// The prover failed.
    Proof(CreateProofError),

    /// The transaction could not be brought up to the tip.
    Advance(String),

    /// The chain reorganized past the block the transaction was built on.
    Reorganized,

    /// Proving took so long that a node no longer admits the transaction.
    TooLate,

    /// The node gave no membership proof of an input, or an inconsistent one.
    MembershipProof,

    /// The node gave no block, or an inconsistent one.
    Chain(ChainError),

    /// The node could not be read.
    Rpc(RpcError),
}

impl From<CreateProofError> for ProveError {
    fn from(error: CreateProofError) -> Self {
        Self::Proof(error)
    }
}

impl From<ChainError> for ProveError {
    fn from(error: ChainError) -> Self {
        Self::Chain(error)
    }
}

impl From<RpcError> for ProveError {
    fn from(error: RpcError) -> Self {
        Self::Rpc(error)
    }
}

impl fmt::Display for ProveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotActive => write!(f, "transaction chaining is not active yet"),
            Self::Proof(error) => write!(f, "the transaction could not be proven: {error}"),
            Self::Advance(error) => {
                write!(
                    f,
                    "the transaction could not be updated to the tip: {error}"
                )
            }
            Self::Reorganized => write!(
                f,
                "the chain reorganized past the block the transaction was built on"
            ),
            Self::TooLate => write!(
                f,
                "proving took so long that the transaction retires too soon to be sent"
            ),
            Self::MembershipProof => {
                write!(f, "the node gave no valid membership proof of an input")
            }
            Self::Chain(error) => write!(f, "a block could not be read: {error:?}"),
            Self::Rpc(error) => write!(f, "the node could not be read: {error}"),
        }
    }
}

impl std::error::Error for ProveError {}

/// Why the node did not take a transaction.
#[derive(Debug)]
pub enum SubmitError {
    /// The node refused the transaction, so no one has it, and its
    /// reservation is released.
    Refused(SubmitTransactionError),

    /// The node was shutting down, so no one has the transaction, and its
    /// reservation is released.
    ShuttingDown,

    /// The transaction cannot be submitted, as it has no proof. Its
    /// reservation is released.
    NotProven(String),

    /// It is not known whether the node took the transaction, so its
    /// reservation stays until the transaction is confirmed or retires.
    Unknown(RpcError),
}

impl fmt::Display for SubmitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(error) => write!(f, "the node refused the transaction: {error}"),
            Self::ShuttingDown => write!(f, "the node is shutting down"),
            Self::NotProven(error) => write!(f, "the transaction is not proven: {error}"),
            Self::Unknown(error) => {
                write!(f, "the node may or may not have the transaction: {error}")
            }
        }
    }
}

impl std::error::Error for SubmitError {}

/// How the wallet's proofs are made: by `neptune-prover`, of any size, with
/// Triton VM's settings taken from the environment. On RegTest they are mock
/// proofs.
pub(crate) fn proof_job_options(network: Network) -> TritonVmProofJobOptions {
    TritonVmProofJobOptions {
        job_priority: TritonVmJobPriority::Normal,
        job_settings: ProverJobSettings::new(
            None,
            network,
            TxProvingCapability::SingleProof,
            TransactionProofType::SingleProof,
            TritonVmEnvVars::default(),
        ),
        cancel_job_rx: None,
    }
}

/// Prove the transaction of `witness`, for the node that `client` reads, at
/// most 1 block behind the tip when its last proof starts.
///
/// This takes minutes. If it fails, the transaction was not sent, and the
/// caller releases its reservation.
pub async fn prove<C: RpcApi + Clone + Sync>(
    witness: PrimitiveWitness,
    client: &C,
    network: Network,
) -> Result<Transaction, ProveError> {
    let options = proof_job_options(network);
    let height: BlockHeight = client.height().await?.height;
    let rules = ConsensusRuleSet::infer_from(network, height.next());
    if !rules.has_chain_branches() {
        return Err(ProveError::NotActive);
    }
    let single_proof_digest = SingleProof::new(rules).hash();

    let inputs = Inputs::of(&witness);
    let mut mutator_set = witness.mutator_set_accumulator.clone();
    let mut link_tx = forge(
        &link_primitive_witness(witness),
        single_proof_digest,
        rules,
        vm_job_queue(),
        options.clone(),
    )
    .await?;

    loop {
        if link_tx
            .kernel
            .kernel
            .retires_before(Timestamp::now() + ADMISSION_RETIREMENT_MARGIN)
        {
            return Err(ProveError::TooLate);
        }
        let (lag, catch_up) = inputs.catch_up(&mutator_set, client).await?;
        if lag <= MAX_LAG_AT_FIX {
            break;
        }
        link_tx = link_tx
            .new_with_updated_mutator_set_records(
                &mutator_set,
                &catch_up,
                single_proof_digest,
                vm_job_queue(),
                options.clone(),
            )
            .await
            .map_err(|error| ProveError::Advance(format!("{error:#}")))?;
        mutator_set = catch_up.new_mutator_set;
    }

    Ok(fix_link_tx(link_tx, rules, vm_job_queue(), options).await?)
}

/// Submit `transaction`, which the wallet of `state` built, to the node, which
/// relays it and keeps it up to date. If the node certainly did not take it,
/// release its reservation.
pub async fn submit(
    state: &mut WalletState,
    transaction: Transaction,
    client: &impl RpcApi,
) -> Result<(), SubmitError> {
    let kernel = transaction.kernel.clone();
    let result = match transaction.try_into() {
        Err(error) => Err(SubmitError::NotProven(error)),
        Ok(transaction) => match client.submit_transaction(transaction).await {
            Ok(response) if response.success => Ok(()),
            Ok(_) => Err(SubmitError::ShuttingDown),
            Err(RpcError::SubmitTransaction(error)) => Err(SubmitError::Refused(error)),
            Err(error) => Err(SubmitError::Unknown(error)),
        },
    };
    if !matches!(result, Ok(()) | Err(SubmitError::Unknown(_))) {
        state.release(&kernel);
    }
    result
}

/// `witness` as a witness of the chain pipeline with no thruputs, which
/// takes nothing but its fields: its kernel stays the same, and so do the
/// witnesses of its lock scripts and type scripts.
pub(crate) fn link_primitive_witness(witness: PrimitiveWitness) -> LinkPrimitiveWitness {
    LinkPrimitiveWitness {
        input_utxos: witness.input_utxos,
        input_membership_proofs: witness.input_membership_proofs,
        thruput_sender_randomnesses: vec![],
        thruput_receiver_digests: vec![],
        lock_scripts_and_witnesses: witness.lock_scripts_and_witnesses,
        type_scripts_and_witnesses: witness.type_scripts_and_witnesses,
        output_utxos: witness.output_utxos,
        output_sender_randomnesses: witness.output_sender_randomnesses,
        output_receiver_digests: witness.output_receiver_digests,
        mutator_set_accumulator: witness.mutator_set_accumulator,
        kernel: LinkKernel {
            kernel: witness.kernel,
            thruputs: vec![],
        },
    }
}

/// What bringing a transaction's inputs up to the tip takes: for each input,
/// in order, its item, sender randomness, receiver preimage and AOCL leaf
/// index.
struct Inputs(Vec<(Digest, Digest, Digest, u64)>);

impl Inputs {
    fn of(witness: &PrimitiveWitness) -> Self {
        Self(
            witness
                .input_utxos
                .utxos
                .iter()
                .zip(&witness.input_membership_proofs)
                .map(|(utxo, proof)| {
                    (
                        Tip5::hash(utxo),
                        proof.sender_randomness,
                        proof.receiver_preimage,
                        proof.aocl_leaf_index,
                    )
                })
                .collect(),
        )
    }

    /// The number of blocks from the one whose mutator set is `old` to the tip,
    /// and what updates a transaction from the one to the other.
    async fn catch_up<C: RpcApi + Clone + Sync>(
        &self,
        old: &MutatorSetAccumulator,
        client: &C,
    ) -> Result<(usize, MutatorSetCatchUp), ProveError> {
        let index_sets = self
            .0
            .iter()
            .map(|&(item, sender_randomness, receiver_preimage, leaf)| {
                AbsoluteIndexSet::compute(item, sender_randomness, receiver_preimage, leaf)
            })
            .collect();
        let snapshot = client.restore_membership_proof(index_sets).await?.snapshot;
        if snapshot.membership_proofs.len() != self.0.len() {
            return Err(ProveError::MembershipProof);
        }
        let new_mutator_set = MutatorSetAccumulator::from(snapshot.synced_mutator_set);
        let new_inputs = self
            .0
            .iter()
            .zip(snapshot.membership_proofs)
            .map(
                |(&(item, sender_randomness, receiver_preimage, leaf), proof)| {
                    proof
                        .extract_ms_membership_proof(leaf, sender_randomness, receiver_preimage)
                        .map(|proof| new_mutator_set.drop(item, &proof))
                        .ok_or(ProveError::MembershipProof)
                },
            )
            .collect::<Result<_, _>>()?;

        let chain = RpcChain {
            client: client.clone(),
        };
        let (lag, appended_aocl_leafs) =
            appended_leafs(&chain, snapshot.synced_hash, old.aocl.num_leafs()).await?;
        let mut aocl = old.aocl.clone();
        for &leaf in &appended_aocl_leafs {
            aocl.append(leaf);
        }
        if aocl != new_mutator_set.aocl {
            return Err(ProveError::Reorganized);
        }

        Ok((
            lag,
            MutatorSetCatchUp {
                new_mutator_set,
                new_inputs,
                appended_aocl_leafs,
            },
        ))
    }
}

/// The number of blocks, going back from the block with hash `tip`, until one
/// after which the AOCL has `num_leafs` leafs, and the leafs these blocks
/// appended, oldest first.
async fn appended_leafs(
    chain: &impl Chain,
    tip: Digest,
    num_leafs: u64,
) -> Result<(usize, Vec<Digest>), ProveError> {
    let mut appended = vec![];
    let mut hash = tip;
    loop {
        let block = chain.block(hash).await?;
        let leafs: Vec<_> = block
            .outputs
            .iter()
            .map(|output| output.canonical_commitment)
            .chain(
                block
                    .guesser_outputs()
                    .map(|(_, output, _)| output.canonical_commitment),
            )
            .collect();
        let leafs_after = block.first_leaf_index + leafs.len() as u64;
        if leafs_after == num_leafs {
            break;
        }
        if leafs_after < num_leafs || block.id.height.is_genesis() {
            return Err(ProveError::Reorganized);
        }
        appended.push(leafs);
        hash = block.parent;
    }

    let lag = appended.len();
    Ok((lag, appended.into_iter().rev().flatten().collect()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A transaction's witness of the chain pipeline is valid, and is the one
    /// `neptune-consensus` derives, but for the type scripts' witnesses.
    #[tokio::test]
    async fn a_send_is_a_valid_witness_of_the_chain_pipeline() {
        use proptest::strategy::Strategy;
        use proptest::strategy::ValueTree;
        use proptest::test_runner::TestRunner;

        let witness = PrimitiveWitness::arbitrary_with_size_numbers(Some(2), 2, 2)
            .new_tree(&mut TestRunner::deterministic())
            .unwrap()
            .current();
        let link = link_primitive_witness(witness.clone());
        link.validate().await.unwrap();
        // `neptune-consensus` computes the type scripts' witnesses again, for
        // the same programs; the wallet keeps its own.
        let mut derived = LinkPrimitiveWitness::from_primitive_witness(witness, 0);
        derived.validate().await.unwrap();
        let programs = |link: &LinkPrimitiveWitness| -> Vec<Digest> {
            link.type_scripts_and_witnesses
                .iter()
                .map(|script| script.program.hash())
                .collect()
        };
        assert_eq!(programs(&derived), programs(&link));
        derived.type_scripts_and_witnesses = link.type_scripts_and_witnesses.clone();
        assert_eq!(derived, link);
    }

    /// The node's limits are what the wallet takes them to be.
    #[test]
    fn the_nodes_limits_are_as_assumed() {
        assert_eq!(
            neptune_mempool::recent_mutator_sets::MAX_TX_SYNC_DEPTH,
            MAX_LAG_AT_ADMISSION
        );
        assert_eq!(
            neptune_mempool::mempool::ADMISSION_RETIREMENT_MARGIN,
            ADMISSION_RETIREMENT_MARGIN
        );
        assert_eq!(MAX_LAG_AT_ADMISSION, MAX_LAG_AT_FIX + 2);
    }
}
