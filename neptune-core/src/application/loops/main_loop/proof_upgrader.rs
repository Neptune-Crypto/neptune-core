use std::sync::Arc;

use itertools::Itertools;
use neptune_consensus::block::mutator_set_update::MutatorSetCatchUp;
use neptune_consensus::chaintx::cast::cast;
use neptune_consensus::chaintx::chain::chain;
use neptune_consensus::chaintx::forge::forge;
use neptune_consensus::chaintx::link_primitive_witness::LinkPrimitiveWitness;
use neptune_consensus::chaintx::link_tx::LinkTx;
use neptune_consensus::consensus_rule_set::ConsensusRuleSet;
use neptune_consensus::proof_abstractions::tasm::program::TritonProgram;
use neptune_consensus::proof_abstractions::tasm::program::TritonVmProofJobOptions;
use neptune_consensus::proof_abstractions::triton_vm_job_queue::TritonVmJobPriority;
use neptune_consensus::proof_abstractions::triton_vm_job_queue::TritonVmJobQueue;
use neptune_consensus::proof_abstractions::tx_proving_capability::TxProvingCapability;
use neptune_consensus::transaction::primitive_witness::PrimitiveWitness;
use neptune_consensus::transaction::transaction_kernel::TransactionKernel;
use neptune_consensus::transaction::transaction_proof::TransactionProofType;
use neptune_consensus::transaction::validity::neptune_proof::Proof;
use neptune_consensus::transaction::validity::proof_collection::ProofCollection;
use neptune_consensus::transaction::validity::single_proof::fix_link_tx;
use neptune_consensus::transaction::validity::single_proof::SingleProof;
use neptune_consensus::transaction::Transaction;
use neptune_consensus::transaction::TransactionProof;
use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;
use neptune_mempool::transaction_kernel_id::TransactionKernelId;
use neptune_mempool::transaction_kernel_id::Txid;
use neptune_mempool::upgrade_incentive::UpgradeIncentive;
use neptune_mempool::upgrade_priority::UpgradePriority;
use neptune_mutator_set::mutator_set_accumulator::MutatorSetAccumulator;
use neptune_primitives::block_height::BlockHeight;
use neptune_primitives::timestamp::Timestamp;
use neptune_wallet::address::ReceivingAddress;
use neptune_wallet::expected_utxo::ExpectedUtxo;
use neptune_wallet::expected_utxo::UtxoNotifier;
use neptune_wallet::transaction_details::TransactionDetails;
use neptune_wallet::utxo_notification::UtxoNotificationMedium;
use neptune_wallet::utxo_notification::UtxoNotificationMethod;
use neptune_wallet::wallet_entropy::WalletEntropy;
use num_traits::Zero;
use rand::rngs::StdRng;
use rand::RngExt;
use rand::SeedableRng;
use tasm_lib::prelude::Digest;
use tracing::error;
use tracing::info;
use tracing::warn;

use crate::api::tx_initiation::builder::transaction_proof_builder::TransactionProofBuilder;
use crate::api::tx_initiation::builder::triton_vm_proof_job_options_builder::TritonVmProofJobOptionsBuilder;
use crate::application::loops::peer_loop::channel::MainToPeerTask;
use crate::state::GlobalState;
use crate::state::GlobalStateLock;

pub(crate) const SEARCH_DEPTH_FOR_BLOCKS_FOR_MS_UPDATE: usize = 100;
const MINIMUM_FEE_FOR_FREE_MERGE: NativeCurrencyAmount =
    NativeCurrencyAmount::from_nau(NativeCurrencyAmount::coin_as_nau() / 2000);

/// Enumerates the types of 'proof upgrades' that can be done.
///
/// A transaction proof can be in need of upgrading, either because it cannot
/// be shared in its current state without leaking secret keys, or to make it
/// more likely that a miner picks up this transaction.
#[derive(Clone, Debug)]
pub enum UpgradeJob {
    PrimitiveWitnessToProofCollection(PrimitiveWitnessToProofCollection),
    PrimitiveWitnessToSingleProof(PrimitiveWitnessToSingleProof),
    ProofCollectionToSingleProof(Box<ProofCollectionToSingleProof>),
    Merge {
        left_kernel: TransactionKernel,
        single_proof_left: Proof,
        right_kernel: TransactionKernel,
        single_proof_right: Proof,
        shuffle_seed: [u8; 32],
        mutator_set: MutatorSetAccumulator,
        upgrade_incentive: UpgradeIncentive,
    },
    UpdateMutatorSetData(UpdateMutatorSetDataJob),

    /// Raise the fee of a single proof-backed mempool transaction ("target")
    /// by merging it with a transaction initiated by this node that does
    /// nothing but pay a fee. The fee transaction is upgraded to a single
    /// proof for the merger only; it is never shared on its own.
    BumpFee {
        fee_transaction: PrimitiveWitnessToSingleProof,
        target_kernel: TransactionKernel,
        target_single_proof: Proof,
        shuffle_seed: [u8; 32],
    },

    /// Fix a resolved link transaction into a `SingleProof`-backed
    /// transaction with the same txid. Performed for free: only "raise" is a
    /// paid operation. The incentive reflects this node's own interest in
    /// the transaction, e.g. having initiated (part of) it.
    Fix {
        link_tx: LinkTx,
        mutator_set: MutatorSetAccumulator,
        upgrade_incentive: UpgradeIncentive,
    },
}

#[derive(Clone, Debug)]
pub struct ProofCollectionToSingleProof {
    kernel: TransactionKernel,
    proof: ProofCollection,
    mutator_set: MutatorSetAccumulator,
    upgrade_incentive: UpgradeIncentive,
    gobble_fee_recipient: ReceivingAddress,
    gobble_fee_recipient_preimage: Option<Digest>,
}

impl ProofCollectionToSingleProof {
    pub(crate) fn new(
        kernel: TransactionKernel,
        proof: ProofCollection,
        mutator_set: MutatorSetAccumulator,
        upgrade_incentive: UpgradeIncentive,
        gobble_fee_recipient: ReceivingAddress,
        gobble_fee_recipient_preimage: Option<Digest>,
    ) -> Self {
        Self {
            kernel,
            proof,
            mutator_set,
            upgrade_incentive,
            gobble_fee_recipient,
            gobble_fee_recipient_preimage,
        }
    }

    /// The gobbling fee charged for this upgrade job, the recipient address for
    /// this fee, and that address' receiver preimage if one is known.
    ///
    /// Gobbling fees are *only* charged when a transaction is upgraded from
    /// proof-collection to single-proof.
    ///
    /// All other cases are not deemed worth it since constructing a transaction
    /// fee gobbler is ~4x more computationally expensive than merging two
    /// transactions, and ~8x times more expensive than updating a transaction's
    /// mutator set.
    fn gobble_data(&self) -> Option<(NativeCurrencyAmount, ReceivingAddress, Option<Digest>)> {
        let UpgradeIncentive::Gobble(amount) = &self.upgrade_incentive else {
            return None;
        };

        Some((
            *amount,
            self.gobble_fee_recipient.to_owned(),
            self.gobble_fee_recipient_preimage,
        ))
    }
}

/// Forge a [`LinkPrimitiveWitness`] into a proof-backed [`LinkTx`]: the first
/// step of a chained send.
///
/// Like its chain-pipeline siblings [`CastJob`] and [`ChainJob`], not a
/// variant of [`UpgradeJob`]: the output is a [`LinkTx`], not a
/// [`Transaction`], so it does not fit that enum's `upgrade` interface.
#[derive(Clone, Debug)]
pub(crate) struct ForgeJob {
    pub link_primitive_witness: LinkPrimitiveWitness,
    pub consensus_rule_set: ConsensusRuleSet,
}

impl ForgeJob {
    pub(crate) async fn upgrade(
        self,
        triton_vm_job_queue: Arc<TritonVmJobQueue>,
        proof_job_options: TritonVmProofJobOptions,
    ) -> anyhow::Result<LinkTx> {
        let single_proof_digest = SingleProof::new(self.consensus_rule_set).hash();
        Ok(forge(
            &self.link_primitive_witness,
            single_proof_digest,
            self.consensus_rule_set,
            triton_vm_job_queue,
            proof_job_options,
        )
        .await?)
    }
}

/// Cast a `SingleProof`-backed [`Transaction`] into a proof-backed
/// [`LinkTx`], so it can be cut-through, i.e. an operand of [`ChainJob`].
#[derive(Clone, Debug)]
pub(crate) struct CastJob {
    pub transaction: Transaction,
    pub consensus_rule_set: ConsensusRuleSet,
}

impl CastJob {
    pub(crate) async fn upgrade(
        self,
        triton_vm_job_queue: Arc<TritonVmJobQueue>,
        proof_job_options: TritonVmProofJobOptions,
    ) -> anyhow::Result<LinkTx> {
        let single_proof_digest = SingleProof::new(self.consensus_rule_set).hash();
        Ok(cast(
            self.transaction,
            single_proof_digest,
            self.consensus_rule_set,
            triton_vm_job_queue,
            proof_job_options,
        )
        .await?)
    }
}

/// Chain two proof-backed [`LinkTx`]s into one, with maximal cut-through..
#[derive(Clone, Debug)]
pub(crate) struct ChainJob {
    pub left: LinkTx,
    pub right: LinkTx,
    pub shuffle_seed: [u8; 32],
    pub consensus_rule_set: ConsensusRuleSet,
}

impl ChainJob {
    pub(crate) async fn upgrade(
        self,
        triton_vm_job_queue: Arc<TritonVmJobQueue>,
        proof_job_options: TritonVmProofJobOptions,
    ) -> anyhow::Result<LinkTx> {
        let single_proof_digest = SingleProof::new(self.consensus_rule_set).hash();
        Ok(chain(
            self.left,
            self.right,
            single_proof_digest,
            self.consensus_rule_set,
            self.shuffle_seed,
            triton_vm_job_queue,
            proof_job_options,
        )
        .await?)
    }
}

/// Re-target a proof-backed [`LinkTx`] at a newer mutator set, after blocks
/// arrived while a chained send was proving. See [`ForgeJob`].
#[derive(Clone, Debug)]
pub(crate) struct UpdateLinkJob {
    pub link_tx: LinkTx,
    pub old_mutator_set_accumulator: MutatorSetAccumulator,
    pub catch_up: MutatorSetCatchUp,
    pub consensus_rule_set: ConsensusRuleSet,
}

impl UpdateLinkJob {
    pub(crate) async fn upgrade(
        self,
        triton_vm_job_queue: Arc<TritonVmJobQueue>,
        proof_job_options: TritonVmProofJobOptions,
    ) -> anyhow::Result<LinkTx> {
        let single_proof_digest = SingleProof::new(self.consensus_rule_set).hash();
        self.link_tx
            .new_with_updated_mutator_set_records(
                &self.old_mutator_set_accumulator,
                &self.catch_up,
                single_proof_digest,
                triton_vm_job_queue,
                proof_job_options,
            )
            .await
    }
}

/// Fix a resolved [`LinkTx`] into a `SingleProof`-backed [`Transaction`]: the
/// last step of a chained send, and the only one whose output leaves the
/// node. See [`ForgeJob`].
#[derive(Clone, Debug)]
pub(crate) struct FixJob {
    pub link_tx: LinkTx,
    pub consensus_rule_set: ConsensusRuleSet,
}

impl FixJob {
    pub(crate) async fn upgrade(
        self,
        triton_vm_job_queue: Arc<TritonVmJobQueue>,
        proof_job_options: TritonVmProofJobOptions,
    ) -> anyhow::Result<Transaction> {
        Ok(fix_link_tx(
            self.link_tx,
            self.consensus_rule_set,
            triton_vm_job_queue,
            proof_job_options,
        )
        .await?)
    }
}

/// Task
#[derive(Clone, Debug)]
pub struct PrimitiveWitnessToSingleProof {
    pub primitive_witness: PrimitiveWitness,
}

impl PrimitiveWitnessToSingleProof {
    /// Execute the upgrade from a primitive witness to a single proof.
    ///
    /// Takes a very long time to execute, so no locks maybe be held when this
    /// is invoked.
    pub(crate) async fn upgrade(
        self,
        triton_vm_job_queue: Arc<TritonVmJobQueue>,
        proof_job_options: &TritonVmProofJobOptions,
        consensus_rule_set: ConsensusRuleSet,
    ) -> anyhow::Result<Transaction> {
        let options = TritonVmProofJobOptionsBuilder::new()
            .template(proof_job_options)
            .proof_type(TransactionProofType::SingleProof)
            .build();

        info!("Proof-upgrader: Start producing single proof");
        let single_proof = TransactionProofBuilder::new()
            .consensus_rule_set(consensus_rule_set)
            .primitive_witness_ref(&self.primitive_witness)
            .job_queue(triton_vm_job_queue.clone())
            .proof_job_options(options)
            .build()
            .await?;
        info!("Proof-upgrader, single proof: Done");

        Ok(Transaction {
            kernel: self.primitive_witness.kernel,
            proof: single_proof,
        })
    }
}

#[derive(Clone, Debug)]
pub struct PrimitiveWitnessToProofCollection {
    pub primitive_witness: PrimitiveWitness,
}

impl PrimitiveWitnessToProofCollection {
    pub(crate) async fn upgrade(
        self,
        triton_vm_job_queue: Arc<TritonVmJobQueue>,
        proof_job_options: &TritonVmProofJobOptions,
        consensus_rule_set: ConsensusRuleSet,
    ) -> anyhow::Result<Transaction> {
        let options = TritonVmProofJobOptionsBuilder::new()
            .template(proof_job_options)
            .proof_type(TransactionProofType::ProofCollection)
            .build();

        info!("Proof-upgrader: Start producing proof collection");
        let proof_collection = TransactionProofBuilder::new()
            .consensus_rule_set(consensus_rule_set)
            .primitive_witness_ref(&self.primitive_witness)
            .job_queue(triton_vm_job_queue.clone())
            .proof_job_options(options)
            .build()
            .await?;
        info!("Proof-upgrader, proof collection: Done");

        Ok(Transaction {
            kernel: self.primitive_witness.kernel,
            proof: proof_collection,
        })
    }
}

/// A job to update an unsynced single-proof backed transaction to a synced one.
#[derive(Clone, Debug)]
pub struct UpdateMutatorSetDataJob {
    old_kernel: TransactionKernel,
    old_single_proof: Proof,
    old_mutator_set: MutatorSetAccumulator,
    catch_up: MutatorSetCatchUp,
    upgrade_incentive: UpgradeIncentive,

    /// Consensus rules that apply *after* the transaction has been updated.
    consensus_rule_set: ConsensusRuleSet,
}

impl UpdateMutatorSetDataJob {
    pub(crate) fn new(
        old_kernel: TransactionKernel,
        old_single_proof: Proof,
        old_mutator_set: MutatorSetAccumulator,
        catch_up: MutatorSetCatchUp,
        upgrade_incentive: UpgradeIncentive,
        consensus_rule_set: ConsensusRuleSet,
    ) -> Self {
        Self {
            old_kernel,
            old_single_proof,
            old_mutator_set,
            catch_up,
            upgrade_incentive,
            consensus_rule_set,
        }
    }

    pub(crate) async fn upgrade(
        self,
        triton_vm_job_queue: Arc<TritonVmJobQueue>,
        proof_job_options: TritonVmProofJobOptions,
    ) -> anyhow::Result<Transaction> {
        let UpdateMutatorSetDataJob {
            old_kernel,
            old_single_proof,
            old_mutator_set,
            catch_up,
            consensus_rule_set,
            ..
        } = self;
        info!("Proof-upgrader: Start update proof");
        let ret = Transaction::new_with_updated_mutator_set_records_given_proof(
            old_kernel,
            &old_mutator_set,
            &catch_up,
            old_single_proof,
            triton_vm_job_queue,
            proof_job_options,
            None,
            consensus_rule_set,
        )
        .await?;
        info!("Proof-upgrader, update: Done");

        Ok(ret)
    }
}

impl UpgradeJob {
    /// Create an upgrade job from a primitive witness, for upgrading proof-
    /// support for a transaction that this client has initiated.
    ///
    /// Since [PrimitiveWitness] contains secret data, this upgrade job can only
    /// be used for transactions that originate locally.
    pub(super) fn from_primitive_witness(
        tx_proving_capability: TxProvingCapability,
        primitive_witness: PrimitiveWitness,
    ) -> UpgradeJob {
        match tx_proving_capability {
            TxProvingCapability::ProofCollection => {
                UpgradeJob::PrimitiveWitnessToProofCollection(PrimitiveWitnessToProofCollection {
                    primitive_witness,
                })
            }
            TxProvingCapability::SingleProof => {
                UpgradeJob::PrimitiveWitnessToSingleProof(PrimitiveWitnessToSingleProof {
                    primitive_witness,
                })
            }
            TxProvingCapability::PrimitiveWitness => {
                panic!("Client cannot have primitive witness capability only")
            }
            TxProvingCapability::LockScript => todo!("TODO: Add support for this"),
        }
    }

    pub(crate) fn upgrade_incentive(&self) -> UpgradeIncentive {
        match self {
            UpgradeJob::PrimitiveWitnessToProofCollection(_) => {
                // If primitive witness is known, transaction must originate
                // from this node.
                UpgradeIncentive::Critical
            }
            UpgradeJob::PrimitiveWitnessToSingleProof { .. } => {
                // If primitive witness is known, transaction must originate
                // from this node.
                UpgradeIncentive::Critical
            }
            UpgradeJob::ProofCollectionToSingleProof(pc2sp) => pc2sp.upgrade_incentive,
            // Pays out of this node's wallet.
            UpgradeJob::BumpFee { .. } => UpgradeIncentive::Critical,
            UpgradeJob::Merge {
                upgrade_incentive, ..
            } => *upgrade_incentive,
            UpgradeJob::UpdateMutatorSetData(UpdateMutatorSetDataJob {
                upgrade_incentive, ..
            }) => *upgrade_incentive,
            UpgradeJob::Fix {
                upgrade_incentive, ..
            } => *upgrade_incentive,
        }
    }

    /// Return a list of the transaction IDs that will have their proofs
    /// upgraded with this decision.
    ///
    /// Will return a list of length two in the case of merge, otherwise a list
    /// of length one.
    pub(super) fn affected_txids(&self) -> Vec<TransactionKernelId> {
        match self {
            UpgradeJob::ProofCollectionToSingleProof(pc2sp) => vec![pc2sp.kernel.txid()],
            UpgradeJob::Merge {
                left_kernel,
                right_kernel,
                ..
            } => vec![left_kernel.txid(), right_kernel.txid()],
            UpgradeJob::PrimitiveWitnessToProofCollection(pw_to_pc) => {
                vec![pw_to_pc.primitive_witness.kernel.txid()]
            }
            UpgradeJob::PrimitiveWitnessToSingleProof(pw_to_sp) => {
                vec![pw_to_sp.primitive_witness.kernel.txid()]
            }
            UpgradeJob::UpdateMutatorSetData(update_job) => vec![update_job.old_kernel.txid()],
            UpgradeJob::BumpFee {
                fee_transaction,
                target_kernel,
                ..
            } => vec![
                fee_transaction.primitive_witness.kernel.txid(),
                target_kernel.txid(),
            ],
            UpgradeJob::Fix { link_tx, .. } => vec![link_tx.txid()],
        }
    }

    /// Return the mutator set that this transaction is assumed to be valid
    /// under, after the upgrade.
    fn mutator_set(&self) -> MutatorSetAccumulator {
        match self {
            UpgradeJob::PrimitiveWitnessToProofCollection(pw_to_pc) => {
                pw_to_pc.primitive_witness.mutator_set_accumulator.clone()
            }
            UpgradeJob::PrimitiveWitnessToSingleProof(pw_to_sp) => {
                pw_to_sp.primitive_witness.mutator_set_accumulator.clone()
            }
            UpgradeJob::ProofCollectionToSingleProof(pc2sp) => pc2sp.mutator_set.clone(),
            UpgradeJob::Merge { mutator_set, .. } => mutator_set.clone(),
            UpgradeJob::BumpFee {
                fee_transaction, ..
            } => fee_transaction
                .primitive_witness
                .mutator_set_accumulator
                .clone(),
            UpgradeJob::Fix { mutator_set, .. } => mutator_set.clone(),
            UpgradeJob::UpdateMutatorSetData(update_mutator_set_data_job) => {
                update_mutator_set_data_job.catch_up.new_mutator_set.clone()
            }
        }
    }

    /// Produce an appropriate log message for the case where the transaction is
    /// no longer confirmable after a successful proof-upgrade. This could be
    /// because a faster proof-upgrader upgraded the transaction and it got
    /// mined in the meantime, or in the case of a merge, one of the inputs to
    /// the merge upgrade got mined.
    fn double_spend_warn_msg(&self) -> &str {
        match self {
            UpgradeJob::Merge { .. } => "Maybe an input to the merge got mined already?",
            UpgradeJob::BumpFee { .. } => "Transaction got mined before its fee could be bumped?",
            UpgradeJob::PrimitiveWitnessToProofCollection { .. } => {
                "Your own transaction already got mined?"
            }
            UpgradeJob::PrimitiveWitnessToSingleProof { .. } => {
                "Your own transaction already got mined?"
            }
            UpgradeJob::ProofCollectionToSingleProof { .. } => {
                "Someone else upgraded the proof-collection and mined it?"
            }
            UpgradeJob::UpdateMutatorSetData(_) => {
                "Transaction got mined while this update job was running?"
            }
            UpgradeJob::Fix { .. } => {
                "The link transaction got mined or fixed by someone else already?"
            }
        }
    }

    /// Upgrade transaction proofs, inserts upgraded tx into the mempool and
    /// informs peers of this new transaction.
    pub(crate) async fn handle_upgrade(
        self,
        triton_vm_job_queue: Arc<TritonVmJobQueue>,
        mut global_state_lock: GlobalStateLock,
        main_to_peer_channel: tokio::sync::broadcast::Sender<MainToPeerTask>,
    ) {
        let mut upgrade_job = self;

        // process in a loop.  in case a new block comes in while processing
        // the current tx, then we can move on to the next, and so on.
        loop {
            /* Prepare upgrade */
            let upgrade_incentive = upgrade_job.upgrade_incentive();
            let priority = match upgrade_incentive {
                UpgradeIncentive::Critical => TritonVmJobPriority::High,
                _ => TritonVmJobPriority::Low,
            };
            let affected_txids = upgrade_job.affected_txids();
            let mutator_set_for_tx = upgrade_job.mutator_set();
            let job_options = global_state_lock.cli().proof_job_options(priority);

            // It's a important to *not* hold any locks when proving happens.
            // Otherwise, entire application freezes!!
            let (wallet_entropy, block_height) = {
                let state = global_state_lock.lock_guard().await;
                (
                    state.wallet_state.wallet_entropy.clone(),
                    state.chain.tip().header().height,
                )
            };

            /* Perform upgrade by generating a new Triton VM proof */
            // No locks may be held here!
            let fee_notification_medium: UtxoNotificationMedium =
                global_state_lock.cli().fee_notification.into();
            let (upgraded, gobbler_expected_utxo) = match upgrade_job
                .clone()
                .upgrade(
                    triton_vm_job_queue.clone(),
                    job_options,
                    &wallet_entropy,
                    block_height,
                    fee_notification_medium,
                )
                .await
            {
                Ok((upgraded_tx, expected_utxo)) => {
                    info!(
                        "Successfully upgraded transaction {}",
                        upgraded_tx.kernel.txid()
                    );
                    (upgraded_tx, expected_utxo)
                }
                Err(e) => {
                    error!(
                        "UpgradeProof job failed for transaction(s) {}. error: {e}",
                        affected_txids.iter().join("; ")
                    );
                    error!(
                        "Consider lowering your proving capability to {}, in case it is set higher.\nCurrent proving \
                        capability is set to: {}.",
                        TxProvingCapability::ProofCollection,
                        global_state_lock.cli().proving_capability()
                    );

                    // Pass over these transactions until the next block, so
                    // that one job that cannot succeed does not keep every
                    // other candidate from being upgraded.
                    global_state_lock
                        .lock_guard_mut()
                        .await
                        .mempool_record_upgrade_failure(affected_txids);

                    return;
                }
            };

            /* Check if upgrade resulted in valid transaction */
            upgrade_job = {
                let mut global_state = global_state_lock.lock_guard_mut().await;

                // Notify wallet of gobbler UTXO
                global_state
                    .wallet_state
                    .add_expected_utxos(gobbler_expected_utxo)
                    .await;

                let tip_mutator_set = global_state.chain.tip_mutator_set_after();
                let transaction_is_up_to_date =
                    upgraded.kernel.mutator_set_hash == tip_mutator_set.hash();

                let network = global_state.cli().network;
                let consensus_rule_set = ConsensusRuleSet::infer_from(network, block_height);
                if transaction_is_up_to_date {
                    // Did the transaction get mined while the proof upgrade
                    // job was running? If so, don't share it or insert it into
                    // the mempool. Notice that this double-spend check can
                    // only be made if the mutator set is up to date.

                    if !upgraded.is_confirmable_relative_to(&tip_mutator_set) {
                        let verbose_log_msg = upgrade_job.double_spend_warn_msg();
                        warn!("Upgraded transaction is no longer confirmable. {verbose_log_msg}");
                        global_state.mempool_remove(upgraded.kernel.txid()).await;
                        return;
                    }

                    /* Handle successful upgrade */
                    // Insert tx into mempool before notifying peers, so we're
                    // sure to have it when they ask.
                    global_state
                        .mempool_insert(upgraded.clone(), upgrade_incentive.into())
                        .await;
                    drop(global_state); // sooner is better.

                    // Inform all peers about our hard work
                    let peer_msg =
                        MainToPeerTask::TransactionNotification((&upgraded).try_into().unwrap());

                    if let Err(e) = main_to_peer_channel.send(peer_msg) {
                        // panic only if receiver_count is non-zero.
                        let receiver_count = main_to_peer_channel.receiver_count();
                        assert_eq!(
                            receiver_count, 0,
                            "failed to broadcast message from main to {} peers: {:?}",
                            receiver_count, e
                        );
                    }

                    info!("Successfully handled proof upgrade.");

                    // If the proof upgrade resulted in a single proof
                    // transaction, this node should be capable of performing
                    // a merge. Do that if it raises the total fee amount.
                    if let TransactionProof::SingleProof(single_proof_left) = upgraded.proof {
                        let merge_tx = global_state_lock
                            .lock_guard()
                            .await
                            .mempool()
                            .merge_partner(
                                &upgraded.kernel,
                                consensus_rule_set,
                                MINIMUM_FEE_FOR_FREE_MERGE,
                            );
                        if let Some((right_kernel, single_proof_right, right_priority)) = merge_tx {
                            info!("Found merge candidate for newly upgraded transaction.");

                            let mut rng: StdRng =
                                SeedableRng::from_seed(wallet_entropy.shuffle_seed(block_height));
                            let shuffle_seed: [u8; 32] = rng.random();
                            let left_priority: UpgradePriority = upgrade_incentive.into();
                            let new_priority = left_priority + right_priority;
                            let gobbling_fee = NativeCurrencyAmount::zero();
                            let merge_job = UpgradeJob::Merge {
                                left_kernel: upgraded.kernel,
                                single_proof_left,
                                right_kernel,
                                single_proof_right,
                                shuffle_seed,
                                mutator_set: upgrade_job.mutator_set(),
                                upgrade_incentive: new_priority
                                    .incentive_given_gobble_potential(gobbling_fee),
                            };

                            upgrade_job = merge_job;

                            continue;
                        }
                    }

                    return;
                }

                info!(
                    "Transaction is deprecated after upgrade because of new block(s). Affected txs: [{}]",
                    affected_txids.iter().join("\n"));

                let inputs = upgraded
                    .kernel
                    .inputs
                    .iter()
                    .map(|removal_record| removal_record.absolute_indices)
                    .collect::<Vec<_>>();
                let Some((_, catch_up)) = global_state
                    .chain
                    .archival_state()
                    .catch_up_to_tip(
                        mutator_set_for_tx.hash(),
                        &inputs,
                        SEARCH_DEPTH_FOR_BLOCKS_FOR_MS_UPDATE,
                    )
                    .await
                else {
                    info!("Couldn't find path from old mutator set to current tip. Did a reorganization happen?");
                    return;
                };

                if let TransactionProof::SingleProof(single_proof) = upgraded.proof {
                    // Transaction is single-proof supported but MS data is deprecated. Create new
                    // upgrade job to fix that.
                    let upgrade_incentive = upgrade_incentive.after_upgrade();
                    let ms_update_job = UpdateMutatorSetDataJob {
                        old_kernel: upgraded.kernel,
                        old_single_proof: single_proof,
                        old_mutator_set: mutator_set_for_tx,
                        catch_up,
                        upgrade_incentive,
                        consensus_rule_set,
                    };
                    UpgradeJob::UpdateMutatorSetData(ms_update_job)
                } else {
                    match upgrade_job {
                        UpgradeJob::PrimitiveWitnessToProofCollection(pw_to_pc) => {
                            // Transaction is proof collection supported but MS data is deprecated.
                            // Since proof collections cannot be updated, we instead update the
                            // primitive witness and create a new job to upgrade the updated
                            // primitive witness to a proof collection.
                            let Some(new_pw) = global_state
                                .chain
                                .archival_state()
                                .catch_up_primitive_witness(&pw_to_pc.primitive_witness)
                                .await
                            else {
                                info!("Couldn't restore the primitive witness at the tip.");
                                return;
                            };
                            UpgradeJob::PrimitiveWitnessToProofCollection(
                                PrimitiveWitnessToProofCollection {
                                    primitive_witness: new_pw,
                                },
                            )
                        }
                        UpgradeJob::PrimitiveWitnessToSingleProof { .. } => unreachable!(),
                        UpgradeJob::ProofCollectionToSingleProof { .. } => unreachable!(),
                        UpgradeJob::Fix { .. } => unreachable!(),
                        UpgradeJob::Merge { .. } => unreachable!(),
                        UpgradeJob::BumpFee { .. } => unreachable!(),
                        UpgradeJob::UpdateMutatorSetData(_) => unreachable!(),
                    }
                }
            };
        }
    }

    /// Build a single-proof backed gobbler transaction that can be used to
    /// charge another transaction for upgrading a proof.
    ///
    /// Returns the transaction and the to-be-expected UTXO if node uses
    /// off-chain fee notificaitons.
    #[expect(clippy::too_many_arguments)]
    async fn build_gobbler(
        gobbling_fee: NativeCurrencyAmount,
        gobbling_recipient: ReceivingAddress,
        receiver_preimage: Option<Digest>,
        fee_notification_medium: UtxoNotificationMedium,
        triton_vm_job_queue: Arc<TritonVmJobQueue>,
        proof_job_options: TritonVmProofJobOptions,
        current_block_height: BlockHeight,
        mutator_set: MutatorSetAccumulator,
        old_tx_timestamp: Timestamp,
    ) -> anyhow::Result<(Transaction, Option<ExpectedUtxo>)> {
        info!("Producing gobbler-transaction for a value of {gobbling_fee}");

        let receiver_digest = gobbling_recipient.privacy_digest();
        let utxo_notification_method = match fee_notification_medium {
            UtxoNotificationMedium::OnChain => UtxoNotificationMethod::OnChain(gobbling_recipient),
            UtxoNotificationMedium::OffChain => {
                UtxoNotificationMethod::OffChain(gobbling_recipient)
            }
        };

        let sender_randomness = WalletEntropy::sender_randomness_without_own_seed(
            current_block_height,
            receiver_digest,
        );
        let gobbler = TransactionDetails::fee_gobbler(
            gobbling_fee,
            sender_randomness,
            mutator_set,
            old_tx_timestamp,
            utxo_notification_method,
            proof_job_options.job_settings.network(),
        );

        let gobbler_witness = gobbler.primitive_witness();

        let expected_utxo = match receiver_preimage {
            Some(preimage) if fee_notification_medium == UtxoNotificationMedium::OffChain => {
                gobbler
                    .tx_outputs
                    .expected_utxos(UtxoNotifier::FeeGobbler, preimage)
            }
            _ => vec![],
        };
        let expected_utxo = match expected_utxo.len() {
            0 => None,
            1 => Some(expected_utxo[0].clone()),
            _ => panic!("Fee gobbler can maximum create one known output"),
        };

        // ensure that proof-type is SingleProof
        let options = TritonVmProofJobOptionsBuilder::new()
            .template(&proof_job_options)
            .proof_type(TransactionProofType::SingleProof)
            .build();

        let consensus_rule_set = ConsensusRuleSet::infer_from(
            proof_job_options.job_settings.network(),
            current_block_height,
        );
        let proof = TransactionProofBuilder::new()
            .consensus_rule_set(consensus_rule_set)
            .primitive_witness_ref(&gobbler_witness)
            .job_queue(triton_vm_job_queue.clone())
            .proof_job_options(options)
            .build()
            .await?;

        info!("Done producing gobbler-transaction for a value of {gobbling_fee}");
        let gobbler_tx = Transaction {
            kernel: gobbler_witness.kernel,
            proof,
        };

        Ok((gobbler_tx, expected_utxo))
    }

    /// Execute the proof upgrade.
    ///
    /// Upgrades transactions to a proof of higher quality that is more likely
    /// to be picked up by a miner. Returns the upgraded proof, or an error if
    /// the prover is already in use and the proof_job_options is set to not
    /// wait if prover is busy.
    ///
    /// Charges a fee for the upgrade task if this is desirable, and returns
    /// the to-be-expected UTXO associated with this fee.
    pub(crate) async fn upgrade(
        self,
        triton_vm_job_queue: Arc<TritonVmJobQueue>,
        proof_job_options: TritonVmProofJobOptions,
        own_wallet_entropy: &WalletEntropy,
        current_block_height: BlockHeight,
        fee_notification_medium: UtxoNotificationMedium,
    ) -> anyhow::Result<(Transaction, Option<ExpectedUtxo>)> {
        let network = proof_job_options.job_settings.network();
        let consensus_rule_set = ConsensusRuleSet::infer_from(network, current_block_height);

        match self {
            UpgradeJob::ProofCollectionToSingleProof(pc2sp) => {
                let proof = pc2sp.proof.clone();
                let single_proof = TransactionProofBuilder::new()
                    .consensus_rule_set(consensus_rule_set)
                    .proof_collection(proof)
                    .job_queue(triton_vm_job_queue.clone())
                    .proof_job_options(proof_job_options.clone())
                    .build()
                    .await?;
                info!("Proof-upgrader, to single proof: Done");

                let upgraded_tx = Transaction {
                    kernel: pc2sp.kernel.clone(),
                    proof: single_proof,
                };

                let gobble_data = pc2sp.gobble_data();

                let (tx, gobbler_expected_utxo) =
                    if let Some((gobble_amt, gobble_receiver, receiver_preimage)) = gobble_data {
                        // A fee is charged for proof upgrading
                        let mutator_set = pc2sp.mutator_set;
                        let old_tx_timestamp = pc2sp.kernel.timestamp;
                        let mut rng: StdRng = SeedableRng::from_seed(
                            own_wallet_entropy.shuffle_seed(current_block_height.next()),
                        );
                        let gobble_shuffle_seed: [u8; 32] = rng.random();

                        let (gobbler, gobbler_eutxo) = Self::build_gobbler(
                            gobble_amt,
                            gobble_receiver,
                            receiver_preimage,
                            fee_notification_medium,
                            triton_vm_job_queue.clone(),
                            proof_job_options.clone(),
                            current_block_height,
                            mutator_set,
                            old_tx_timestamp,
                        )
                        .await?;

                        info!("Proof-upgrader: Start merging with gobbler");
                        let merged = gobbler
                            .merge_with(
                                upgraded_tx,
                                gobble_shuffle_seed,
                                triton_vm_job_queue.clone(),
                                proof_job_options,
                                consensus_rule_set,
                            )
                            .await?;
                        info!("Proof-upgrader merging with gobbler: Done");

                        (merged, gobbler_eutxo)
                    } else {
                        // No fee is charged for proof upgrading
                        (upgraded_tx, None)
                    };

                Ok((tx, gobbler_expected_utxo))
            }
            UpgradeJob::Merge {
                left_kernel,
                single_proof_left,
                right_kernel,
                single_proof_right,
                shuffle_seed,
                ..
            } => {
                let left = Transaction {
                    kernel: left_kernel.to_owned(),
                    proof: TransactionProof::SingleProof(single_proof_left.to_owned()),
                };
                let right = Transaction {
                    kernel: right_kernel.to_owned(),
                    proof: TransactionProof::SingleProof(single_proof_right.to_owned()),
                };
                info!("Proof-upgrader: Start merging");
                let ret = Transaction::merge_with(
                    left,
                    right,
                    shuffle_seed.to_owned(),
                    triton_vm_job_queue.clone(),
                    proof_job_options.clone(),
                    consensus_rule_set,
                )
                .await?;
                info!("Proof-upgrader, merge: Done");

                Ok((ret, None))
            }
            UpgradeJob::BumpFee {
                fee_transaction,
                target_kernel,
                target_single_proof,
                shuffle_seed,
            } => {
                let fee_transaction = fee_transaction
                    .upgrade(
                        triton_vm_job_queue.clone(),
                        &proof_job_options,
                        consensus_rule_set,
                    )
                    .await?;
                let target = Transaction {
                    kernel: target_kernel,
                    proof: TransactionProof::SingleProof(target_single_proof),
                };
                info!("Proof-upgrader: Start merging with fee transaction");
                let ret = fee_transaction
                    .merge_with(
                        target,
                        shuffle_seed,
                        triton_vm_job_queue.clone(),
                        proof_job_options,
                        consensus_rule_set,
                    )
                    .await?;
                info!("Proof-upgrader, bump fee: Done");

                Ok((ret, None))
            }
            UpgradeJob::PrimitiveWitnessToProofCollection(pw_to_pc) => Ok((
                pw_to_pc
                    .upgrade(
                        triton_vm_job_queue.clone(),
                        &proof_job_options,
                        consensus_rule_set,
                    )
                    .await?,
                None,
            )),
            UpgradeJob::PrimitiveWitnessToSingleProof(pw_to_sp) => Ok((
                pw_to_sp
                    .upgrade(
                        triton_vm_job_queue.clone(),
                        &proof_job_options,
                        consensus_rule_set,
                    )
                    .await?,
                None,
            )),
            UpgradeJob::UpdateMutatorSetData(update_job) => {
                let ret = update_job
                    .upgrade(triton_vm_job_queue, proof_job_options)
                    .await?;
                Ok((ret, None))
            }
            UpgradeJob::Fix { link_tx, .. } => {
                let ret = FixJob {
                    link_tx,
                    consensus_rule_set,
                }
                .upgrade(triton_vm_job_queue, proof_job_options)
                .await?;
                info!("Proof-upgrader, fix: Done");
                Ok((ret, None))
            }
        }
    }
}

/// Return an [UpgradeJob] that describes work that can be done to upgrade the
/// proof-quality of a transaction found in mempool. Also reports the value
/// of this job to the wallet of this node. The value reported will be zero for
/// all 3rd party transactions.
pub(super) async fn get_upgrade_task_from_mempool(
    global_state: &GlobalState,
) -> Option<UpgradeJob> {
    let tip_mutator_set = global_state.chain.tip_mutator_set_after();
    let gobbling_fraction = global_state.gobbling_fraction();
    let min_gobbling_fee = global_state.min_gobbling_fee();
    let num_proofs_threshold = global_state.max_num_proofs();

    let upgrade_filter = global_state.cli().tx_upgrade_filter;

    // Do we have a resolved link transaction to fix? Fixing gobbles nothing,
    // but our own interest in the transaction can still make it urgent. A
    // foreign one is fixed only if this node upgrades for free.
    let fix_job = global_state
        .mempool()
        .preferred_link_fix(upgrade_filter)
        .map(|(link_tx, priority)| {
            let upgrade_incentive =
                priority.incentive_given_gobble_potential(NativeCurrencyAmount::zero());
            (link_tx, upgrade_incentive)
        })
        .filter(|(_, upgrade_incentive)| upgrade_incentive.upgrade_is_worth_it(min_gobbling_fee))
        .map(|(link_tx, upgrade_incentive)| UpgradeJob::Fix {
            link_tx: link_tx.to_owned(),
            mutator_set: tip_mutator_set.clone(),
            upgrade_incentive,
        });

    // Do we have any `ProofCollection`s? These may be raised to a SingleProof
    // even when they are no longer synced to the current tip: raising a
    // ProofCollection does not depend on the mutator set, and the resulting
    // (possibly unsynced) SingleProof can be cheaply updated to the tip
    // afterwards.
    //
    // Decide whether there is a worthwhile ProofCollection to raise while the
    // mempool is still borrowed, and only clone the (potentially large)
    // ProofCollection when we are actually going to build the job.
    let proof_collection_candidate = global_state
        .mempool()
        .preferred_proof_collection(num_proofs_threshold, upgrade_filter)
        .and_then(|(kernel, proof, upgrade_priority)| {
            let gobbling_potential = kernel.fee.lossy_f64_fraction_mul(gobbling_fraction);
            let upgrade_incentive =
                upgrade_priority.incentive_given_gobble_potential(gobbling_potential);
            upgrade_incentive
                .upgrade_is_worth_it(min_gobbling_fee)
                .then(|| (kernel.to_owned(), proof.to_owned(), upgrade_incentive))
        });

    let raise_job = if let Some((kernel, proof, upgrade_incentive)) = proof_collection_candidate {
        // Build the raise job against the transaction's *own* mutator set
        // (looked up in the archival state), so that any fee-gobbler ends up
        // on the same mutator set as the raised transaction and the two can
        // be merged.
        match global_state
            .upgrade_proof_collection_job(kernel, proof, upgrade_incentive)
            .await
        {
            Ok(raise_job) => Some(UpgradeJob::ProofCollectionToSingleProof(Box::new(
                raise_job,
            ))),
            Err(error) => {
                warn!("Could not build ProofCollection upgrade job: {error}");
                None
            }
        }
    } else {
        None
    };

    if let Some(upgrade_job) = &raise_job {
        if let UpgradeIncentive::Critical = upgrade_job.upgrade_incentive() {
            return raise_job;
        }
    }

    // Do we have any unsynced single proofs, worthy of an update?
    let update_job = global_state
        .preferred_update_job_from_mempool(min_gobbling_fee, upgrade_filter)
        .await;
    let update_job = update_job.map(UpgradeJob::UpdateMutatorSetData);

    // Can we merge two single proofs?
    let merge_job = if let Some((
        [(left_kernel, left_single_proof), (right_kernel, right_single_proof)],
        upgrade_priority,
    )) = global_state
        .mempool()
        .preferred_single_proof_pair(upgrade_filter)
    {
        // Sanity check
        assert_eq!(
            left_kernel.mutator_set_hash, right_kernel.mutator_set_hash,
            "Mempool must return transactions with matching mutator set hashes."
        );
        if left_kernel.mutator_set_hash != tip_mutator_set.hash() {
            error!(
                "Deprecated transactions returned by mempool for merging. This shouldn't happen."
            );
            return None;
        }

        let gobbling_potential =
            (left_kernel.fee + right_kernel.fee).lossy_f64_fraction_mul(gobbling_fraction);
        let upgrade_incentive =
            upgrade_priority.incentive_given_gobble_potential(gobbling_potential);
        if upgrade_incentive.upgrade_is_worth_it(min_gobbling_fee) {
            let mut rng: StdRng = SeedableRng::from_seed(global_state.shuffle_seed());
            let upgrade_decision = UpgradeJob::Merge {
                left_kernel: left_kernel.to_owned(),
                single_proof_left: left_single_proof.to_owned(),
                right_kernel: right_kernel.to_owned(),
                single_proof_right: right_single_proof.to_owned(),
                shuffle_seed: rng.random(),
                mutator_set: tip_mutator_set,
                upgrade_incentive,
            };
            Some(upgrade_decision)
        } else {
            None
        }
    } else {
        None
    };

    // pick the most profitable option
    let mut jobs = [raise_job, merge_job, update_job, fix_job]
        .into_iter()
        .flatten()
        .collect_vec();
    jobs.sort_by_key(|job| job.upgrade_incentive());

    jobs.last().cloned()
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::collections::HashSet;

    use macro_rules_attr::apply;
    use neptune_consensus::block::test_helpers::invalid_empty_block;
    use neptune_consensus::block::test_helpers::invalid_empty_block_with_timestamp;
    use neptune_consensus::block::Block;
    use neptune_mempool::upgrade_priority::UpgradePriority;
    use neptune_primitives::network::Network;
    use neptune_wallet::address::generation_address::GenerationReceivingAddress;
    use neptune_wallet::transaction_output::TxOutput;
    use tokio::sync::broadcast;
    use tokio::sync::broadcast::error::TryRecvError;
    use tracing_test::traced_test;

    use super::*;
    use crate::application::config::cli_args;
    use crate::state::transaction::tx_creation_config::TxCreationConfig;
    use crate::tests::shared::blocks::fake_block_successor_with_merged_tx;
    use crate::tests::shared::globalstate::get_test_genesis_setup;
    use crate::tests::shared::globalstate::mock_genesis_global_state;
    use crate::tests::shared::globalstate::state_with_premine_and_self_mined_blocks;
    use crate::tests::shared_tokio_runtime;
    use crate::PEER_CHANNEL_CAPACITY;

    /// Returns a transaction initiated by the global state provided as
    /// argument. Assumes balance is sufficient to make this transaction.
    async fn transaction_from_state(
        mut state: GlobalStateLock,
        seed: u64,
        proof_quality: TxProvingCapability,
        fee: NativeCurrencyAmount,
    ) -> Arc<Transaction> {
        let mut rng: StdRng = SeedableRng::seed_from_u64(seed);
        let receiving_address = GenerationReceivingAddress::derive_from_seed(rng.random());
        let tx_outputs = vec![TxOutput::onchain_native_currency(
            NativeCurrencyAmount::coins(1),
            rng.random(),
            receiving_address.into(),
            true,
        )]
        .into();

        let (change_key, block_height) = {
            let mut gsm = state.lock_guard_mut().await;
            let change_key = gsm.wallet_state.next_unused_symmetric_key().await;
            let block_height = gsm.chain.tip().header().height;
            (change_key, block_height)
        };
        let dummy = TritonVmJobQueue::get_instance();
        let timestamp = Network::Main.launch_date() + Timestamp::months(7);
        let config = TxCreationConfig::default()
            .recover_change_off_chain(change_key.into())
            .with_prover_capability(proof_quality)
            .use_job_queue(dummy);
        let consensus_rule_set = ConsensusRuleSet::infer_from(state.cli().network, block_height);
        let tx = state
            .api()
            .tx_initiator_internal()
            .create_transaction(tx_outputs, fee, timestamp, config, consensus_rule_set)
            .await
            .unwrap();

        tx.transaction
    }

    #[traced_test]
    #[apply(shared_tokio_runtime)]
    async fn foreign_link_is_fixed_only_when_upgrading_for_free() {
        use neptune_consensus::chaintx::link_kernel::LinkKernel;
        use neptune_consensus::chaintx::link_tx::LinkTx;
        use neptune_consensus::chaintx::link_tx::LinkTxProof;
        use neptune_consensus::transaction::test_helpers::make_plenty_mock_transaction_supported_by_invalid_single_proofs;
        use neptune_consensus::transaction::transaction_kernel::TransactionKernelModifier;
        use neptune_consensus::transaction::validity::neptune_proof::NeptuneProof;

        let network = Network::Main;
        let mutator_set_hash = Block::genesis(network)
            .mutator_set_accumulator_after()
            .unwrap()
            .hash();
        let [tx] = make_plenty_mock_transaction_supported_by_invalid_single_proofs(1)
            .try_into()
            .unwrap();
        let resolved_foreign_link = LinkTx {
            kernel: LinkKernel {
                kernel: TransactionKernelModifier::default()
                    .mutator_set_hash(mutator_set_hash)
                    .modify(tx.kernel),
                thruputs: vec![],
            },
            proof: LinkTxProof::Proof(NeptuneProof::invalid()),
        };

        for (min_gobbling_fee, expect_fix) in [
            (NativeCurrencyAmount::coins(1), false),
            (NativeCurrencyAmount::coins(0), true),
        ] {
            let cli_args = cli_args::Args {
                min_gobbling_fee,
                network,
                tx_proving_capability: Some(TxProvingCapability::SingleProof),
                ..Default::default()
            };
            let mut bob = mock_genesis_global_state(2, WalletEntropy::new_random(), cli_args).await;
            bob.lock_guard_mut()
                .await
                .mempool_insert_link(resolved_foreign_link.clone(), UpgradePriority::Irrelevant)
                .await;

            let job = get_upgrade_task_from_mempool(&*bob.lock_guard().await).await;
            assert_eq!(expect_fix, matches!(job, Some(UpgradeJob::Fix { .. })));
        }
    }

    #[apply(shared_tokio_runtime)]
    async fn updates_after_foreign_raise() {
        // Verify that Bob has an interest in updating Alice's transaction
        // after having raised it, as he collected fees when raising the
        // transaction.
        let network = Network::RegTest;

        let cli_args = cli_args::Args {
            min_gobbling_fee: NativeCurrencyAmount::from_nau(5),
            network,
            tx_proving_capability: Some(TxProvingCapability::SingleProof),
            gobbling_fraction: 1.0,
            ..Default::default()
        };

        let mut alice =
            mock_genesis_global_state(2, WalletEntropy::devnet_wallet(), cli_args.clone()).await;
        let pc_fee = NativeCurrencyAmount::coins(1);
        let px_tx_for_raise = transaction_from_state(
            alice.clone(),
            512777439428,
            TxProvingCapability::ProofCollection,
            pc_fee,
        )
        .await;
        alice
            .lock_guard_mut()
            .await
            .mempool_insert(px_tx_for_raise.clone().into(), UpgradePriority::Critical)
            .await;

        let mut bob =
            mock_genesis_global_state(2, WalletEntropy::new_random(), cli_args.clone()).await;
        let job = {
            let mut bob = bob.lock_guard_mut().await;
            bob.mock_mempool_time(px_tx_for_raise.kernel.timestamp);
            bob.mempool_insert(px_tx_for_raise.clone().into(), UpgradePriority::Irrelevant)
                .await;

            get_upgrade_task_from_mempool(&bob).await.unwrap()
        };

        assert!(
            matches!(job, UpgradeJob::ProofCollectionToSingleProof(_)),
            "Expected proof-collection to single-proof job"
        );

        let (main_to_peer_tx, main_to_peer_rx) =
            broadcast::channel::<MainToPeerTask>(PEER_CHANNEL_CAPACITY);
        job.handle_upgrade(
            TritonVmJobQueue::get_instance(),
            bob.clone(),
            main_to_peer_tx,
        )
        .await;

        let genesis = Block::genesis(network);
        let block1 = invalid_empty_block(&genesis, network);
        bob.set_new_tip(block1.clone()).await.unwrap();

        let bob = bob.lock_guard().await;
        let new_job = get_upgrade_task_from_mempool(&bob).await.unwrap();

        let UpgradeJob::UpdateMutatorSetData(new_job) = new_job else {
            panic!("Expected ms-update job");
        };

        assert_eq!(
            UpgradeIncentive::BalanceAffecting(pc_fee),
            new_job.upgrade_incentive,
            "Upgrade incentive must match gobbled fee"
        );
        assert!(
            new_job
                .upgrade_incentive
                .upgrade_is_worth_it(bob.min_gobbling_fee()),
            "Update must be worthy after successful raise"
        );

        drop(main_to_peer_rx);
    }

    #[traced_test]
    #[apply(shared_tokio_runtime)]
    async fn upgrades_unsynced_foreign_proof_collection() {
        // Issue #946: a ProofCollection that has become unsynced because a
        // new block arrived must still be picked up for raising by the proof
        // upgrader. The raised (still unsynced) SingleProof can then be cheaply
        // updated to the tip.
        let network = Network::RegTest;
        let cli_args = cli_args::Args {
            min_gobbling_fee: NativeCurrencyAmount::from_nau(5),
            network,
            tx_proving_capability: Some(TxProvingCapability::SingleProof),
            gobbling_fraction: 1.0,
            ..Default::default()
        };

        let alice =
            mock_genesis_global_state(2, WalletEntropy::devnet_wallet(), cli_args.clone()).await;
        let pc_fee = NativeCurrencyAmount::coins(1);
        let pc_tx = transaction_from_state(
            alice.clone(),
            512777439428,
            TxProvingCapability::ProofCollection,
            pc_fee,
        )
        .await;

        let mut bob =
            mock_genesis_global_state(2, WalletEntropy::new_random(), cli_args.clone()).await;
        {
            let mut bob = bob.lock_guard_mut().await;
            bob.mock_mempool_time(pc_tx.kernel.timestamp);
            bob.mempool_insert(pc_tx.clone().into(), UpgradePriority::Irrelevant)
                .await;
        }

        // A new block arrives *before* the raise, making the ProofCollection
        // unsynced. It must be retained (#946a) rather than kicked out.
        let genesis = Block::genesis(network);
        let block1 = invalid_empty_block(&genesis, network);
        bob.set_new_tip(block1.clone()).await.unwrap();

        let bob = bob.lock_guard().await;
        assert!(
            bob.mempool().contains(pc_tx.kernel.txid()),
            "unsynced ProofCollection must be retained across a new block (#946a)"
        );

        // The upgrader still returns a raise job for the now-unsynced PC.
        let Some(job @ UpgradeJob::ProofCollectionToSingleProof(_)) =
            get_upgrade_task_from_mempool(&bob).await
        else {
            panic!("unsynced foreign ProofCollection must still yield a raise job (#946b)");
        };

        // The raise job must target the transaction's *own* (older) mutator set
        // rather than the current tip, so that a fee-gobbler is built on the
        // same mutator set as the raised transaction and the two can be merged.
        assert_eq!(
            pc_tx.kernel.mutator_set_hash,
            job.mutator_set().hash(),
            "raise job must use the transaction's own mutator set"
        );
        assert_ne!(
            bob.chain.tip_mutator_set_after().hash(),
            job.mutator_set().hash(),
            "sanity: the transaction is genuinely unsynced to the tip"
        );
    }

    #[traced_test]
    #[apply(shared_tokio_runtime)]
    async fn unsynced_raise_registers_offchain_gobbler_utxos() {
        // Regression test for #946: raising an *unsynced* ProofCollection with
        // an off-chain fee-gobbler must still register the gobbler's expected
        // UTXOs (the upgrader's reward).
        let network = Network::RegTest;
        let cli_args = cli_args::Args {
            min_gobbling_fee: NativeCurrencyAmount::from_nau(5),
            network,
            tx_proving_capability: Some(TxProvingCapability::SingleProof),
            gobbling_fraction: 1.0,
            // Off-chain fee notification makes the gobbler produce expected
            // UTXOs that the wallet must record (no mining address is set, so
            // `mining_rewards_address` yields a preimage the wallet can spend).
            fee_notification:
                neptune_wallet::fee_notification_policy::FeeNotificationPolicy::OffChain,
            ..Default::default()
        };

        let alice =
            mock_genesis_global_state(2, WalletEntropy::devnet_wallet(), cli_args.clone()).await;
        let pc_fee = NativeCurrencyAmount::coins(1);
        let pc_tx = transaction_from_state(
            alice.clone(),
            512777439428,
            TxProvingCapability::ProofCollection,
            pc_fee,
        )
        .await;

        let mut bob =
            mock_genesis_global_state(2, WalletEntropy::new_random(), cli_args.clone()).await;
        {
            let mut bob = bob.lock_guard_mut().await;
            bob.mock_mempool_time(pc_tx.kernel.timestamp);
            bob.mempool_insert(pc_tx.clone().into(), UpgradePriority::Irrelevant)
                .await;
        }

        // A new block makes the ProofCollection unsynced
        let genesis = Block::genesis(network);
        let block1 = invalid_empty_block(&genesis, network);
        bob.set_new_tip(block1.clone()).await.unwrap();

        let num_expected_before = bob
            .lock_guard()
            .await
            .wallet_state
            .num_expected_utxos()
            .await;

        // Fetch and execute the raise job for the now-unsynced ProofCollection.
        let job = {
            let bob = bob.lock_guard().await;
            get_upgrade_task_from_mempool(&bob).await.unwrap()
        };
        assert!(
            matches!(job, UpgradeJob::ProofCollectionToSingleProof(_)),
            "expected a ProofCollection -> SingleProof raise job"
        );

        let (main_to_peer_tx, main_to_peer_rx) =
            broadcast::channel::<MainToPeerTask>(PEER_CHANNEL_CAPACITY);
        job.handle_upgrade(
            TritonVmJobQueue::get_instance(),
            bob.clone(),
            main_to_peer_tx,
        )
        .await;

        // The gobbler's expected UTXO must be registered even though the raise
        // was performed against an older (unsynced) mutator set.
        let num_expected_after = bob
            .lock_guard()
            .await
            .wallet_state
            .num_expected_utxos()
            .await;
        assert!(
            num_expected_after > num_expected_before,
            "off-chain gobbler expected UTXO must be registered on the unsynced raise path (#946)"
        );

        // Once upgraded (raised and updated), the transaction must be ready for
        // block inclusion.
        let txs = bob
            .lock_guard()
            .await
            .mempool()
            .get_transactions_for_block_composition(
                ConsensusRuleSet::default(),
                network,
                usize::MAX,
                None,
                NativeCurrencyAmount::zero(),
            );
        assert_eq!(1, txs.len());

        drop(main_to_peer_rx);
    }

    #[traced_test]
    #[apply(shared_tokio_runtime)]
    async fn dont_upgrade_foreign_proof_collection_if_fee_too_low() {
        let network = Network::Testnet(42);

        // Alice is premine recipient, so she can make a transaction (after
        // expiry of timelock). Rando is not premine recipient.
        let cli_args = cli_args::Args {
            min_gobbling_fee: NativeCurrencyAmount::from_nau(5),
            network,
            ..Default::default()
        };
        let alice =
            mock_genesis_global_state(2, WalletEntropy::devnet_wallet(), cli_args.clone()).await;
        let pc_tx_low_fee = transaction_from_state(
            alice.clone(),
            512777439428,
            TxProvingCapability::ProofCollection,
            NativeCurrencyAmount::from_nau(2),
        )
        .await;

        for upgrade_priority in [UpgradePriority::Irrelevant, UpgradePriority::Critical] {
            let mut rando =
                mock_genesis_global_state(2, WalletEntropy::new_random(), cli_args.clone()).await;
            let mut rando = rando.lock_guard_mut().await;
            rando
                .mempool_insert(pc_tx_low_fee.clone().into(), upgrade_priority)
                .await;
            assert!(
                !upgrade_priority.is_irrelevant()
                    && get_upgrade_task_from_mempool(&rando).await.is_some()
                    || upgrade_priority.is_irrelevant()
                        && get_upgrade_task_from_mempool(&rando).await.is_none()
            );

            // A high-fee paying transaction must be returned for upgrading
            // regardless of value to the caller.
            let pc_tx_high_fee = transaction_from_state(
                alice.clone(),
                512777439428,
                TxProvingCapability::ProofCollection,
                NativeCurrencyAmount::from_nau(1_000_000_000),
            )
            .await;
            rando
                .mempool_insert(pc_tx_high_fee.clone().into(), UpgradePriority::Irrelevant)
                .await;
            let job = get_upgrade_task_from_mempool(&rando).await.unwrap();
            let UpgradeJob::ProofCollectionToSingleProof(pc2sp) = job else {
                panic!("Expected proof-collection to single-proof job");
            };

            assert_eq!(
                pc_tx_high_fee.kernel.txid(),
                pc2sp.kernel.txid(),
                "Returned job must be the one with a high fee"
            );
        }
    }

    #[traced_test]
    #[apply(shared_tokio_runtime)]
    async fn happy_path() {
        let network = Network::Testnet(42);

        for proving_capability in [
            TxProvingCapability::ProofCollection,
            TxProvingCapability::SingleProof,
        ] {
            let mut cli = cli_args::Args::default_with_network(network);
            cli.tx_proving_capability = Some(proving_capability);

            // Alice is premine recipient, so she can make a transaction (after
            // expiry of timelock).
            let (main_to_peer_tx, mut main_to_peer_rx, _bob_peer_to_main_tx, _, _, _, mut alice, _) =
                get_test_genesis_setup(2, cli).await.unwrap();
            let pwtx = transaction_from_state(
                alice.clone(),
                512777439428,
                TxProvingCapability::PrimitiveWitness,
                NativeCurrencyAmount::from_nau(100),
            )
            .await;

            alice
                .lock_guard_mut()
                .await
                .mempool_insert((*pwtx).clone(), UpgradePriority::Critical)
                .await;
            let TransactionProof::Witness(pw) = &pwtx.proof else {
                panic!("Expected PW-backed tx");
            };
            let pw_to_tx_upgrade_job =
                UpgradeJob::from_primitive_witness(proving_capability, pw.to_owned());
            pw_to_tx_upgrade_job
                .handle_upgrade(
                    TritonVmJobQueue::get_instance(),
                    alice.clone(),
                    main_to_peer_tx,
                )
                .await;

            let peer_msg = main_to_peer_rx.recv().await.unwrap();
            let MainToPeerTask::TransactionNotification(tx_notification) = peer_msg else {
                panic!("Proof upgrader must inform peer tasks about upgraded tx");
            };

            assert_eq!(
                pwtx.kernel.txid(),
                tx_notification.txid,
                "TXID in peer msg must match that from transaction"
            );

            // Ensure PC/SP-backed tx exists in mempool
            let mempool_tx = alice
                .lock_guard()
                .await
                .mempool()
                .get(pwtx.kernel.txid())
                .unwrap()
                .to_owned();
            match proving_capability {
                TxProvingCapability::LockScript => unreachable!(),
                TxProvingCapability::PrimitiveWitness => unreachable!(),
                TxProvingCapability::ProofCollection => assert!(
                    matches!(mempool_tx.proof, TransactionProof::ProofCollection(_)),
                    "Tx in mempool must be backed with {proving_capability} after upgrade"
                ),
                TxProvingCapability::SingleProof => assert!(
                    matches!(mempool_tx.proof, TransactionProof::SingleProof(_)),
                    "Tx in mempool must be backed with {proving_capability} after upgrade"
                ),
            }

            let block_height = alice.lock_guard_mut().await.chain.tip().header().height;
            let consensus_rule_set = ConsensusRuleSet::infer_from(network, block_height);
            assert!(mempool_tx.is_valid(network, consensus_rule_set).await);
        }
    }

    #[traced_test]
    #[apply(shared_tokio_runtime)]
    async fn race_condition_with_one_new_block() {
        let network = Network::Testnet(42);
        let proving_capabilities = [
            TxProvingCapability::ProofCollection,
            TxProvingCapability::SingleProof,
        ];
        for proving_capability in proving_capabilities {
            let mut cli = cli_args::Args::default_with_network(network);
            cli.tx_proving_capability = Some(proving_capability);

            // Alice is premine recipient, so she can make a transaction (after
            // expiry of timelock).
            let (main_to_peer_tx, mut main_to_peer_rx, _, _, _, _, mut alice, _) =
                get_test_genesis_setup(2, cli).await.unwrap();
            let pwtx = transaction_from_state(
                alice.clone(),
                512777439429,
                TxProvingCapability::PrimitiveWitness,
                NativeCurrencyAmount::from_nau(100),
            )
            .await;
            assert!(
                pwtx.is_valid(
                    network,
                    ConsensusRuleSet::infer_from(network, BlockHeight::genesis())
                )
                .await
            );
            alice
                .lock_guard_mut()
                .await
                .mempool_insert((*pwtx).clone(), UpgradePriority::Critical)
                .await;
            let TransactionProof::Witness(pw) = &pwtx.proof else {
                panic!("Expected PW-backed tx");
            };

            let upgrade_job = UpgradeJob::from_primitive_witness(proving_capability, pw.to_owned());

            // Before handle upgrade completes, a new block comes in. Making the
            // method have to do more work.
            let genesis_block = Block::genesis(network);
            let block1 =
                invalid_empty_block_with_timestamp(&genesis_block, pwtx.kernel.timestamp, network);
            let block1_msu = block1.mutator_set_update(network).unwrap();
            println!(
                "block1_msu #addition records: {}; block1_msu #removal records: {}",
                block1_msu.additions.len(),
                block1_msu.removals.len()
            );
            alice.set_new_tip(block1.clone()).await.unwrap();

            upgrade_job
                .handle_upgrade(
                    TritonVmJobQueue::get_instance(),
                    alice.clone(),
                    main_to_peer_tx,
                )
                .await;

            let peer_msg = main_to_peer_rx.recv().await.unwrap();
            let MainToPeerTask::TransactionNotification(tx_notification) = peer_msg else {
                panic!("Proof upgrader must inform peer tasks about upgraded tx");
            };

            assert_eq!(
                pwtx.kernel.txid(),
                tx_notification.txid,
                "TXID in peer msg must match that from transaction"
            );

            // Ensure correct proof-type
            let mempool_tx = alice
                .lock_guard()
                .await
                .mempool()
                .get(pwtx.kernel.txid())
                .unwrap()
                .to_owned();
            match proving_capability {
                TxProvingCapability::LockScript => unreachable!(),
                TxProvingCapability::PrimitiveWitness => unreachable!(),
                TxProvingCapability::ProofCollection => assert!(
                    matches!(mempool_tx.proof, TransactionProof::ProofCollection(_)),
                    "Tx in mempool must be backed with {proving_capability} after upgrade"
                ),
                TxProvingCapability::SingleProof => assert!(
                    matches!(mempool_tx.proof, TransactionProof::SingleProof(_)),
                    "Tx in mempool must be backed with {proving_capability} after upgrade"
                ),
            }

            let consensus_rule_set = ConsensusRuleSet::infer_from(network, block1.header().height);
            assert!(mempool_tx.is_valid(network, consensus_rule_set).await);

            // Ensure tx was updated to latest mutator set
            let mutator_set_accumulator_after =
                alice.lock_guard().await.chain.tip_mutator_set_after();
            assert!(mempool_tx.is_confirmable_relative_to(&mutator_set_accumulator_after));
        }
    }

    #[traced_test]
    #[apply(shared_tokio_runtime)]
    async fn bump_fee_merges_unshared_fee_transaction_into_target() {
        let network = Network::Testnet(42);

        let mut rng: StdRng = StdRng::seed_from_u64(512777439430);
        let cli = cli_args::Args {
            network,
            tx_proving_capability: Some(TxProvingCapability::SingleProof),
            ..Default::default()
        };
        let mut bob =
            state_with_premine_and_self_mined_blocks(cli, rng.random::<[Digest; 2]>()).await;
        let (main_to_peer_tx, main_to_peer_rx) =
            broadcast::channel::<MainToPeerTask>(PEER_CHANNEL_CAPACITY);

        let target_fee = NativeCurrencyAmount::coins(2);
        let target = transaction_from_state(
            bob.clone(),
            rng.random(),
            TxProvingCapability::SingleProof,
            target_fee,
        )
        .await;
        bob.lock_guard_mut()
            .await
            .mempool_insert(target.clone().into(), UpgradePriority::Irrelevant)
            .await;

        let added_fee = NativeCurrencyAmount::coins(3);
        let fee_tx = transaction_from_state(
            bob.clone(),
            rng.random(),
            TxProvingCapability::PrimitiveWitness,
            added_fee,
        )
        .await;

        // The fee transaction lives in the mempool, witness-backed, while the
        // job is running.
        bob.lock_guard_mut()
            .await
            .mempool_insert(fee_tx.clone().into(), UpgradePriority::Critical)
            .await;

        let TransactionProof::SingleProof(target_single_proof) = target.proof.clone() else {
            panic!("Target must be single proof-backed");
        };
        let job = UpgradeJob::BumpFee {
            fee_transaction: PrimitiveWitnessToSingleProof {
                primitive_witness: fee_tx.proof.clone().into_primitive_witness(),
            },
            target_kernel: target.kernel.clone(),
            target_single_proof,
            shuffle_seed: rng.random(),
        };
        job.handle_upgrade(
            TritonVmJobQueue::get_instance(),
            bob.clone(),
            main_to_peer_tx,
        )
        .await;

        assert_eq!(
            1,
            main_to_peer_rx.len(),
            "Only the merged transaction may be shared, never the fee transaction"
        );

        let bob = bob.lock_guard().await;
        assert_eq!(1, bob.mempool().len(), "Merger must replace both inputs");
        assert!(!bob.mempool().contains(fee_tx.kernel.txid()));
        assert!(!bob.mempool().contains(target.kernel.txid()));

        let (txid, _) = bob.mempool().fee_density_iter().next().unwrap();
        let bumped = bob.mempool().get(txid).unwrap();
        assert_eq!(target_fee + added_fee, bumped.kernel.fee);
        assert_eq!(
            target.kernel.inputs.len() + fee_tx.kernel.inputs.len(),
            bumped.kernel.inputs.len()
        );

        let consensus_rule_set = ConsensusRuleSet::infer_from(network, BlockHeight::genesis());
        assert!(bumped.is_valid(network, consensus_rule_set).await);
    }

    #[traced_test]
    #[apply(shared_tokio_runtime)]
    async fn merge_after_single_proof_upgrade() {
        let network = Network::Testnet(42);

        let mut rng: StdRng = StdRng::seed_from_u64(512777439429);
        let cli = cli_args::Args {
            network,
            tx_proving_capability: Some(TxProvingCapability::SingleProof),
            ..Default::default()
        };

        // Give Bob multiple UTXOs such that at least three transactions can
        // be created.
        let mut bob =
            state_with_premine_and_self_mined_blocks(cli, rng.random::<[Digest; 2]>()).await;
        let (main_to_peer_tx, main_to_peer_rx) =
            broadcast::channel::<MainToPeerTask>(PEER_CHANNEL_CAPACITY);

        // Insert two single proof transactions into the mempool, such that the
        // later primitive witness -> single proof upgrade handler finds a
        // single proof transaction in the mempool that it can merge with, and
        // then another one to merge the merged transaction with.
        let tx_fee = NativeCurrencyAmount::coins(2);
        let mut single_proof_txs = vec![];
        for _ in 0..2 {
            let single_proof_tx = transaction_from_state(
                bob.clone(),
                rng.random(),
                TxProvingCapability::SingleProof,
                tx_fee,
            )
            .await;
            bob.lock_guard_mut()
                .await
                .mempool_insert(single_proof_tx.clone().into(), UpgradePriority::Critical)
                .await;
            single_proof_txs.push(single_proof_tx);
        }

        let second_tx = transaction_from_state(
            bob.clone(),
            rng.random(),
            TxProvingCapability::PrimitiveWitness,
            tx_fee,
        )
        .await;

        let as_sp_upgrade_job =
            UpgradeJob::PrimitiveWitnessToSingleProof(PrimitiveWitnessToSingleProof {
                primitive_witness: second_tx.proof.clone().into_primitive_witness(),
            });
        as_sp_upgrade_job
            .handle_upgrade(
                TritonVmJobQueue::get_instance(),
                bob.clone(),
                main_to_peer_tx,
            )
            .await;
        assert_eq!(
            1,
            bob.lock_guard().await.mempool().len(),
            "Upgraded tx must be merged"
        );

        assert_eq!(
            3,
            main_to_peer_rx.len(),
            "Must have received info about exactly three new transactions, one raise, and two merges"
        );

        let mempool_tx = bob
            .lock_guard()
            .await
            .mempool()
            .get_transactions_for_block_composition(
                ConsensusRuleSet::default(),
                network,
                usize::MAX,
                None,
                NativeCurrencyAmount::zero(),
            );
        assert_eq!(1, mempool_tx.len());
        let mempool_tx = &mempool_tx[0];

        let consensus_rule_set = ConsensusRuleSet::infer_from(network, BlockHeight::genesis());
        assert!(mempool_tx.is_valid(network, consensus_rule_set).await);

        // Verify that all three transactions got merged
        let mempool_inputs: HashSet<_> = mempool_tx
            .kernel
            .inputs
            .iter()
            .map(|x| x.absolute_indices)
            .collect();
        let expected_inputs: HashSet<_> = single_proof_txs
            .iter()
            .chain([&second_tx])
            .flat_map(|tx| tx.kernel.inputs.iter())
            .map(|x| x.absolute_indices)
            .collect();
        assert_eq!(expected_inputs, mempool_inputs);

        let mempool_outputs: HashSet<_> = mempool_tx.kernel.outputs.iter().collect();
        let expected_outputs: HashSet<_> = single_proof_txs
            .iter()
            .chain([&second_tx])
            .flat_map(|tx| tx.kernel.outputs.iter())
            .collect();
        assert_eq!(expected_outputs, mempool_outputs);
    }

    #[traced_test]
    #[apply(shared_tokio_runtime)]
    async fn reward_mining_address_with_gobbling_fee() {
        // Ensure that gobbling fee goes to the right address, the one set in
        // the CLI arguments, if one such is set.
        let network = Network::Testnet(42);

        let mut rng: StdRng = StdRng::seed_from_u64(512777439429);
        let rando = WalletEntropy::new_pseudorandom(rng.random());
        let another_wallet = WalletEntropy::new_pseudorandom(rng.random());
        let mining_address: ReceivingAddress = another_wallet
            .nth_generation_spending_key(0)
            .to_address()
            .into();
        let cli_args = cli_args::Args {
            min_gobbling_fee: NativeCurrencyAmount::from_nau(5),
            network,
            mining_address: Some(mining_address.to_bech32m(network).unwrap()),
            ..Default::default()
        };
        let mut rando = mock_genesis_global_state(2, rando, cli_args.clone()).await;
        let pc_tx = transaction_from_state(
            mock_genesis_global_state(2, WalletEntropy::devnet_wallet(), cli_args.clone())
                .await
                .clone(),
            512777439428,
            TxProvingCapability::ProofCollection,
            NativeCurrencyAmount::from_nau(5_000_000_000),
        )
        .await;

        let mut rando = rando.lock_guard_mut().await;
        rando
            .mempool_insert(pc_tx.clone().into(), UpgradePriority::Irrelevant)
            .await;
        let job = get_upgrade_task_from_mempool(&rando).await.unwrap();

        let UpgradeJob::ProofCollectionToSingleProof(pc2sp) = job else {
            panic!("Expected PC to SP job");
        };

        assert_eq!(
            mining_address, pc2sp.gobble_fee_recipient,
            "Gobble rewardee must match mining address set in CLI"
        );
        assert!(
            pc2sp.gobble_fee_recipient_preimage.is_none(),
            "Don't know fee recipient pre-image when cold tx upgrading"
        )
    }

    #[traced_test]
    #[apply(shared_tokio_runtime)]
    async fn dont_share_partly_mined_merge_upgrade() {
        let network = Network::Testnet(42);

        // Alice is premine recipient and has mined one block, so she can make
        // (at least) two transaction.
        let mut rng: StdRng = StdRng::seed_from_u64(512777439429);
        let cli_args = cli_args::Args {
            network,
            tx_proving_capability: Some(TxProvingCapability::SingleProof),
            tx_proof_upgrading: true,
            ..Default::default()
        };
        let mut alice =
            state_with_premine_and_self_mined_blocks(cli_args, rng.random::<[Digest; 1]>()).await;

        let mut transactions = vec![];
        for _ in 0..=1 {
            let tx_fee = NativeCurrencyAmount::coins(2);
            let single_proof_tx = transaction_from_state(
                alice.clone(),
                rng.random(),
                TxProvingCapability::SingleProof,
                tx_fee,
            )
            .await;
            {
                let mut alice = alice.lock_guard_mut().await;
                alice.mock_mempool_time(single_proof_tx.kernel.timestamp);
                alice
                    .mempool_insert(single_proof_tx.clone().into(), UpgradePriority::Critical)
                    .await;
            }
            transactions.push(single_proof_tx);
        }

        // Test assumption: Transactions do not use overlapping inputs.
        let mut hashset = HashSet::new();
        for tx in &transactions {
            for input in &tx.kernel.inputs {
                let new_input = hashset.insert(input.absolute_indices.to_vec());
                assert!(new_input);
            }
        }

        let merge_upgrade_job = {
            let alice = alice.lock_guard().await;
            get_upgrade_task_from_mempool(&alice).await.unwrap()
        };
        assert!(
            matches!(merge_upgrade_job, UpgradeJob::Merge { .. }),
            "Return upgrade job must be of type merge."
        );

        // Now, one of the transactions get mined. Before the upgrade job that
        // merges the two transactions completes. This means that the merged
        // transaction will be a double-spending transactions as at least one
        // of its inputs has already been spent. This transaction must not be
        // transmitted to peers, as this would cause peers to ban the upgrader
        // for sharing unconfirmable transactions.
        let mined_tx = transactions[0].clone();
        let unmined_tx = transactions[1].clone();
        let block1 = alice.lock_guard().await.chain.tip().to_owned();

        let now = block1.header().timestamp + Timestamp::hours(1);
        let block2 = fake_block_successor_with_merged_tx(
            &block1,
            now,
            false,
            vec![mined_tx.into()],
            rng.random(),
            network,
        )
        .await;
        alice.set_new_tip(block2).await.unwrap();

        let (main_to_peer_tx, mut main_to_peer_rx) =
            broadcast::channel::<MainToPeerTask>(PEER_CHANNEL_CAPACITY);
        merge_upgrade_job
            .handle_upgrade(
                TritonVmJobQueue::get_instance(),
                alice.clone(),
                main_to_peer_tx.clone(),
            )
            .await;

        let peer_msg = main_to_peer_rx.try_recv().unwrap_err();
        assert_eq!(TryRecvError::Empty, peer_msg);

        drop(main_to_peer_tx);

        // Since one transacion got mined, and the other didn't, we should still
        // have the unmined transaction in the mempool. Since this transcation
        // is owned by this client, we want to keep it in the mempool.
        assert_eq!(1, alice.lock_guard().await.mempool().len());
        assert!(alice
            .lock_guard()
            .await
            .mempool()
            .contains(unmined_tx.kernel.txid()));
    }
}
