use neptune_archive::archival_state::ArchivalState;
use neptune_mutator_set::mutator_set_accumulator::MutatorSetAccumulator;
use tasm_lib::prelude::Digest;
use tasm_lib::prelude::Tip5;

use crate::state::wallet::monitored_utxo::MonitoredUtxo;
use crate::state::wallet::monitored_utxo::MonitoredUtxoSpentStatus;
use crate::state::wallet::monitored_utxo_state::MonitoredUtxoState;

/// Enumerates the ways in which UTXO validity (spent status and AOCL inclusion
/// status) can be verified relative to a mutator set.
pub(crate) enum UtxoValidator<'a> {
    /// The node does not maintain an archival state and must thus maintain
    /// membership proofs for all the wallet's UTXOs.
    Light {
        tip: Digest,
        tip_msa: MutatorSetAccumulator,
    },

    /// The node maintains an archival state, so it can get all required
    /// membership proofs on-demand at the time when they are needed from the
    /// archival mutator set. Using the knowledge of all historical blocks,
    /// most checks can be made even faster.
    FullArchival(&'a ArchivalState),

    /// The node maintains an archival mutator set, from which it can get all
    /// required membership proofs on-demand, but the tip and its ancestors
    /// are not in the block storage.
    WithoutBlockHistory(&'a ArchivalState),
}

impl<'a> UtxoValidator<'a> {
    #[inline]
    pub(crate) async fn mutxo_state(&self, monitored_utxo: &MonitoredUtxo) -> MonitoredUtxoState {
        // These spend heights are not considered cryptographically important.
        // Saying "I don't know" or being wrong is okay as it only affects views
        // of spending history -- not spendable UTXOs.
        let spent_height = match monitored_utxo.spent {
            MonitoredUtxoSpentStatus::Unspent => None,
            MonitoredUtxoSpentStatus::SpentInUnknownBlock => None,
            MonitoredUtxoSpentStatus::SpentIn { block_height, .. } => Some(block_height),
        };
        match self {
            UtxoValidator::Light {
                tip: tip_digest,
                tip_msa: mutator_set_accumulator,
            } => {
                if let Some(mp) = monitored_utxo.get_membership_proof_for_block(*tip_digest) {
                    let spent =
                        !mutator_set_accumulator.verify(Tip5::hash(&monitored_utxo.utxo), &mp);
                    if spent {
                        MonitoredUtxoState::Spent(spent_height)
                    } else {
                        MonitoredUtxoState::SyncedAndUnspent
                    }
                } else {
                    MonitoredUtxoState::Unsynced
                }
            }
            UtxoValidator::WithoutBlockHistory(archival_state) => {
                let ams = archival_state.archival_mutator_set.ams();

                let aocl_leaf = ams.aocl.try_get_leaf(monitored_utxo.aocl_leaf_index).await;
                let addition_record = monitored_utxo.addition_record();
                if aocl_leaf != Some(addition_record.canonical_commitment) {
                    return MonitoredUtxoState::Unsynced;
                }

                // Don't trust that all blocks were scanned for spends. Just use
                // the archival mutator set to check if the UTXO is spent.
                let is_spent = ams
                    .absolute_index_set_was_applied(monitored_utxo.absolute_indices())
                    .await;
                if is_spent {
                    MonitoredUtxoState::Spent(spent_height)
                } else {
                    MonitoredUtxoState::SyncedAndUnspent
                }
            }
            UtxoValidator::FullArchival(archival_state) => {
                let synced = {
                    let (block_hash, _, block_height) = monitored_utxo.confirmed_in_block;
                    archival_state
                        .is_canonical_block(block_hash, block_height)
                        .await
                };

                if !synced {
                    return MonitoredUtxoState::Unsynced;
                }

                match monitored_utxo.spent {
                    MonitoredUtxoSpentStatus::Unspent => {
                        return MonitoredUtxoState::SyncedAndUnspent;
                    }
                    MonitoredUtxoSpentStatus::SpentIn {
                        block_hash,
                        block_height,
                        ..
                    } => {
                        if archival_state
                            .is_canonical_block(block_hash, block_height)
                            .await
                        {
                            return MonitoredUtxoState::Spent(spent_height);
                        }
                    }
                    MonitoredUtxoSpentStatus::SpentInUnknownBlock => (),
                };

                // UTXO is marked as spent but we don't know in which block it
                // was spent *or* we registered a block in which it was spent
                // but this block is not canonical.
                // If we don't know when the UTXO was spent, the spending block
                // could have been reorganized away. And even if we know
                // that the block in which the UTXO was spent was reorganized
                // away, it could could have been reorganized away to a chain
                // where the spend also occurred. So we have to check the
                // mutator set to see if the UTXO was actually spent or not.
                // The reason we don't do this for all UTXOs, is that it's too
                // slow compared to inspecting the fields on the monitored UTXO
                // directly.
                let absolute_index_set = monitored_utxo.absolute_indices();
                let is_spent = archival_state
                    .archival_mutator_set
                    .ams()
                    .absolute_index_set_was_applied(absolute_index_set)
                    .await;

                if is_spent {
                    // *Do not* set spend height to known here since you cannot
                    // trust the wallet database for this value when there are
                    // reorganizations.
                    MonitoredUtxoState::Spent(None)
                } else {
                    MonitoredUtxoState::SyncedAndUnspent
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use neptune_mutator_set::ms_membership_proof::MsMembershipProof;

    use super::*;

    impl<'a> UtxoValidator<'a> {
        pub(crate) async fn fetch_ms_membership_proof(
            &self,
            monitored_utxo: &MonitoredUtxo,
        ) -> Option<MsMembershipProof> {
            match self {
                UtxoValidator::Light {
                    tip: tip_digest, ..
                } => monitored_utxo.get_membership_proof_for_block(*tip_digest),
                UtxoValidator::FullArchival(archival_state)
                | UtxoValidator::WithoutBlockHistory(archival_state) => {
                    let item = Tip5::hash(&monitored_utxo.utxo);
                    archival_state
                        .archival_mutator_set
                        .ams()
                        .restore_membership_proof(
                            item,
                            monitored_utxo.sender_randomness,
                            monitored_utxo.receiver_preimage,
                            monitored_utxo.aocl_leaf_index,
                        )
                        .await
                        .ok()
                }
            }
        }
    }
}
