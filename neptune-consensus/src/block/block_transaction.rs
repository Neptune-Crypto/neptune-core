use std::ops::Deref;
use std::sync::Arc;

use anyhow::ensure;
use neptune_primitives::timestamp::Timestamp;

use crate::consensus_rule_set::ConsensusRuleSet;
use crate::proof_abstractions::tasm::program::TritonVmProofJobOptions;
use crate::proof_abstractions::triton_vm_job_queue::TritonVmJobQueue;
use crate::transaction::transaction_kernel::TransactionKernel;
use crate::transaction::transaction_proof::TransactionProof;
use crate::transaction::validity::tasm::single_proof::merge_branch::bound_time_diff::BoundTimeDiff;
use crate::transaction::validity::tasm::single_proof::merge_branch::MergeWitness;
use crate::transaction::Transaction;

/// Newtype for [`TransactionKernel`] where removal records are packed. For use
/// in the context of [`BlockTransaction`]s. See [`BlockTransaction`] for more
/// documentation. The difference between regular [`Transaction`]s and
/// [`BlockTransaction`]s is contained in the kernel, which is why
/// [`BlockTransaction`] has a custom kernel type but not a custom proof type.
#[derive(Debug, Clone)]
pub struct BlockTransactionKernel(TransactionKernel);

impl Deref for BlockTransactionKernel {
    type Target = TransactionKernel;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl From<BlockTransactionKernel> for TransactionKernel {
    fn from(value: BlockTransactionKernel) -> Self {
        value.0
    }
}

impl TryFrom<TransactionKernel> for BlockTransactionKernel {
    type Error = ();

    fn try_from(value: TransactionKernel) -> Result<Self, Self::Error> {
        match value.merge_bit {
            true => Ok(Self(value)),
            false => Err(()),
        }
    }
}

#[derive(Debug, Clone)]
pub enum BlockOrRegularTransactionKernel {
    Block(BlockTransactionKernel),
    Regular(TransactionKernel),
}

impl From<BlockOrRegularTransactionKernel> for TransactionKernel {
    fn from(value: BlockOrRegularTransactionKernel) -> Self {
        match value {
            BlockOrRegularTransactionKernel::Block(block_transaction_kernel) => {
                block_transaction_kernel.0
            }
            BlockOrRegularTransactionKernel::Regular(transaction_kernel) => transaction_kernel,
        }
    }
}

impl Deref for BlockOrRegularTransactionKernel {
    type Target = TransactionKernel;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Block(kernel) => kernel,
            Self::Regular(kernel) => kernel,
        }
    }
}

/// Essentially a newtype for [`Transaction`], specifically for use in the
/// context of *the* transaction in a given block. Contains packed removal
/// records.
///
/// The point about packing is that it does not change type: this operation maps
/// a `Vec<RemovalRecord>` to a `Vec<RemovalRecord>` purely by removing
/// redundant information that can later be added back cheaply.
#[derive(Debug, Clone)]
pub struct BlockTransaction {
    pub(crate) kernel: BlockTransactionKernel,
    pub(crate) proof: TransactionProof,
}

impl TryFrom<Transaction> for BlockTransaction {
    type Error = ();

    fn try_from(value: Transaction) -> Result<Self, Self::Error> {
        Ok(Self {
            kernel: value.kernel.try_into()?,
            proof: value.proof,
        })
    }
}

impl From<BlockTransaction> for Transaction {
    fn from(value: BlockTransaction) -> Self {
        Self {
            kernel: value.kernel.0,
            proof: value.proof,
        }
    }
}

/// A transaction, but when it is undefined or unknown whether it is a
/// regular [`Transaction`] or a [`BlockTransaction`].
#[derive(Debug, Clone)]
pub enum BlockOrRegularTransaction {
    Block(BlockTransaction),
    Regular(Transaction),
}

impl BlockOrRegularTransaction {
    pub fn kernel(&self) -> BlockOrRegularTransactionKernel {
        match self {
            BlockOrRegularTransaction::Block(block_transaction) => {
                BlockOrRegularTransactionKernel::Block(block_transaction.kernel.clone())
            }
            BlockOrRegularTransaction::Regular(transaction) => {
                BlockOrRegularTransactionKernel::Regular(transaction.kernel.clone())
            }
        }
    }

    pub fn proof(&self) -> TransactionProof {
        match self {
            BlockOrRegularTransaction::Block(block_transaction) => block_transaction.proof.clone(),
            BlockOrRegularTransaction::Regular(transaction) => transaction.proof.clone(),
        }
    }
}

impl From<Transaction> for BlockOrRegularTransaction {
    fn from(value: Transaction) -> Self {
        BlockOrRegularTransaction::Regular(value)
    }
}

impl From<BlockTransaction> for BlockOrRegularTransaction {
    fn from(value: BlockTransaction) -> Self {
        BlockOrRegularTransaction::Block(value)
    }
}

impl TryFrom<BlockOrRegularTransaction> for BlockTransaction {
    type Error = ();

    fn try_from(value: BlockOrRegularTransaction) -> Result<Self, Self::Error> {
        match value {
            BlockOrRegularTransaction::Block(block_transaction) => Ok(block_transaction),
            BlockOrRegularTransaction::Regular(_) => Err(()),
        }
    }
}

impl From<BlockOrRegularTransaction> for Transaction {
    fn from(value: BlockOrRegularTransaction) -> Self {
        match value {
            BlockOrRegularTransaction::Block(block_transaction) => Self {
                kernel: block_transaction.kernel.into(),
                proof: block_transaction.proof,
            },
            BlockOrRegularTransaction::Regular(transaction) => transaction,
        }
    }
}

impl BlockTransaction {
    /// Construct a [`BlockTransaction`] from its kernel and proof.
    pub fn new(kernel: BlockTransactionKernel, proof: TransactionProof) -> Self {
        Self { kernel, proof }
    }

    /// The transaction kernel of this block transaction.
    pub fn kernel(&self) -> &TransactionKernel {
        &self.kernel
    }

    /// The proof of this block transaction.
    pub fn proof(&self) -> &TransactionProof {
        &self.proof
    }

    /// Whether a transaction with a coinbase and timestamp `a` can merge with
    /// one with timestamp `b`: the merge proof refuses timestamps that lie
    /// more than 12 hours apart.
    pub fn timestamps_can_merge(a: Timestamp, b: Timestamp) -> bool {
        std::cmp::max(a, b) - std::cmp::min(a, b) <= BoundTimeDiff::MAX_TIMESTAMP_DIFF
    }

    /// Merge a [`BlockTransaction`] or a regular [`Transaction`] with a
    /// regular [`Transaction`], resulting in a [`BlockTransaction`].
    ///
    /// See also: [`Transaction::merge_with`], which should be used if
    ///  - a) the arguments are two regular [`Transaction`]s; and
    ///  - b) the result must be a regular [`Transaction`] as well.
    pub async fn merge(
        coinbase: BlockOrRegularTransaction,
        other: Transaction,
        shuffle_seed: [u8; 32],
        triton_vm_job_queue: Arc<TritonVmJobQueue>,
        proof_job_options: TritonVmProofJobOptions,
        consensus_rule_set: ConsensusRuleSet,
    ) -> anyhow::Result<BlockTransaction> {
        Self::merge_into(
            coinbase,
            other,
            shuffle_seed,
            true,
            triton_vm_job_queue,
            proof_job_options,
            consensus_rule_set,
        )
        .await
    }

    /// Merge a regular [`Transaction`] into a [`BlockTransaction`], keeping
    /// the block transaction's inputs first and the other's after them, so
    /// that an SWBF update tree over the block transaction's inputs extends
    /// by the other's. Outputs and announcements are shuffled as in
    /// [`Self::merge`].
    pub async fn merge_appending(
        block_transaction: BlockTransaction,
        other: Transaction,
        shuffle_seed: [u8; 32],
        triton_vm_job_queue: Arc<TritonVmJobQueue>,
        proof_job_options: TritonVmProofJobOptions,
        consensus_rule_set: ConsensusRuleSet,
    ) -> anyhow::Result<BlockTransaction> {
        Self::merge_into(
            block_transaction.into(),
            other,
            shuffle_seed,
            false,
            triton_vm_job_queue,
            proof_job_options,
            consensus_rule_set,
        )
        .await
    }

    async fn merge_into(
        coinbase: BlockOrRegularTransaction,
        other: Transaction,
        shuffle_seed: [u8; 32],
        shuffle_inputs: bool,
        triton_vm_job_queue: Arc<TritonVmJobQueue>,
        proof_job_options: TritonVmProofJobOptions,
        consensus_rule_set: ConsensusRuleSet,
    ) -> anyhow::Result<BlockTransaction> {
        ensure!(
            Self::timestamps_can_merge(coinbase.kernel().timestamp, other.kernel.timestamp),
            "Time difference may not be too big when merging with coinbase transactions"
        );
        let merge_witness = if shuffle_inputs {
            MergeWitness::for_composition(coinbase, other, shuffle_seed, consensus_rule_set)
        } else {
            MergeWitness::for_composition_appending(
                coinbase,
                other,
                shuffle_seed,
                consensus_rule_set,
            )
        };
        let tx = MergeWitness::merge(
            merge_witness,
            consensus_rule_set,
            triton_vm_job_queue,
            proof_job_options,
        )
        .await?;

        Ok(tx.try_into().expect("Must have merge bit set"))
    }
}

#[cfg(any(test, feature = "test-helpers"))]
impl BlockTransaction {
    /// Upgrade a regular [`Transaction`] into a [`BlockTransaction`] by
    /// setting the merge bit and packing the removal records. If a proof is
    /// supplied, it will (probably) become invalid. Use only in tests where
    /// the proof does not matter.
    pub fn upgrade(tx: Transaction) -> Self {
        use neptune_mutator_set::removal_record::removal_record_list::RemovalRecordList;

        use crate::transaction::transaction_kernel::TransactionKernelModifier;

        let packed = RemovalRecordList::pack(tx.kernel.inputs.clone(), true);
        let kernel = TransactionKernelModifier::default()
            .merge_bit(true)
            .inputs(packed)
            .modify(tx.kernel);
        let transaction = Transaction {
            kernel,
            proof: tx.proof,
        };
        Self::try_from(transaction).expect("just set merge bit")
    }

    /// Produce an invalid [`BlockTransaction`] from a transaction kernel.
    /// Is guaranteed to have an invalid transaction proof. Use only in
    /// tests.
    pub fn from_tx_kernel(kernel: TransactionKernel) -> Self {
        use neptune_mutator_set::removal_record::removal_record_list::RemovalRecordList;

        use crate::transaction::transaction_kernel::TransactionKernelModifier;

        let packed = RemovalRecordList::pack(kernel.inputs.clone(), true);
        let kernel = TransactionKernelModifier::default()
            .merge_bit(true)
            .inputs(packed)
            .modify(kernel);
        let transaction = Transaction {
            kernel,
            proof: TransactionProof::invalid(),
        };
        Self::try_from(transaction).expect("just set merge bit")
    }
}
