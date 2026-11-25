use std::collections::HashMap;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures::StreamExt;
use itertools::Itertools;
use neptune_consensus::block::Block;
use neptune_consensus::consensus_rule_set::ConsensusRuleSet;
use neptune_consensus::transaction::primitive_witness::PrimitiveWitness;
use neptune_consensus::transaction::transaction_kernel::TransactionLustrationError;
use neptune_consensus::transaction::transaction_proof::TransactionProof;
use neptune_consensus::transaction::Transaction;
use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;
use neptune_database::storage::storage_vec::traits::StorageVecStream;
use neptune_mempool::transaction_kernel_id::Txid;
use neptune_mempool::tx_admission;
use neptune_mempool::tx_admission::TxAdmissionError;
use neptune_mutator_set::addition_record::AdditionRecord;
use neptune_mutator_set::removal_record::absolute_index_set::AbsoluteIndexSet;
use neptune_primitives::announcement_flag::AnnouncementFlag;
use neptune_primitives::block_selector::BlockSelector;
use neptune_rpc_api::api::rpc::*;
use neptune_rpc_api::model::block::header::RpcBlockHeader;
use neptune_rpc_api::model::block::header::TransactionKernelWithPriority;
use neptune_rpc_api::model::block::RpcBlock;
use neptune_rpc_api::model::common::RpcNativeCurrencyAmount;
use neptune_rpc_api::model::json::JsonError;
use neptune_rpc_api::model::message::*;
use neptune_rpc_api::model::mining::template::RpcBlockTemplate;
use neptune_rpc_api::model::mining::template::RpcBlockTemplateMetadata;
use neptune_rpc_api::model::wallet::block::RpcWalletBlock;
use neptune_rpc_api::model::wallet::mutator_set::RpcMsMembershipSnapshot;
use neptune_rpc_api::model::wallet::personal_history::InitiatedTransaction;
use neptune_rpc_api::model::wallet::personal_history::InitiatedTransactionInput;
use neptune_rpc_api::model::wallet::personal_history::InitiatedTransactionOutput;
use neptune_rpc_api::model::wallet::personal_history::ReceivedTransactionOutput;
use neptune_rpc_api::model::wallet::personal_history::RpcCoinWithPossibleTimeLock;
use neptune_rpc_api::model::wallet::transaction::RpcPrivateNotificationData;
use neptune_wallet::address::KeyType;
use neptune_wallet::address::ReceivingAddress;
use neptune_wallet::change_policy::ChangePolicy;
use neptune_wallet::transaction_output::TxOutput;
use neptune_wallet::utxo_notification::UtxoNotificationMedium;
use tasm_lib::prelude::Digest;
use tokio::sync::oneshot;
use tracing::debug;

use crate::api::export::InputSelectionPriority;
use crate::api::export::OutputFormat;
use crate::api::tx_initiation::builder::input_selector::InputSelectionPolicy;
use crate::application::json_rpc::server::rpc::RpcServer;
use crate::application::loops::channel::RPCServerToMain;
use crate::state::block_selector::BlockSelectorExt;
use crate::state::mining::mining_state::ValidCoinbaseTx;
use crate::state::wallet::monitored_utxo::MonitoredUtxo;
use crate::state::wallet::sent_transaction::SentTransaction;
use crate::state::wallet::wallet_db_tables::StrongUtxoKey;
use crate::state::wallet::MAX_DERIVATION_INDEX_BUMP;

/// How many membership proofs are derived per acquisition of the state lock.
/// Deriving one reads from disk, and the lock blocks the application of new
/// tips, so the derivations of a request are spread over several acquisitions.
const RESTORE_MEMBERSHIP_PROOF_CHUNK_SIZE: usize = 16;

/// How many times membership-proof derivation is restarted when a new tip
/// arrives while it is running. Every proof in a response must be relative to
/// the same mutator set, so a new tip invalidates the proofs derived so far.
const RESTORE_MEMBERSHIP_PROOF_MAX_ATTEMPTS: usize = 3;

#[async_trait]
impl RpcApi for RpcServer {
    async fn network_call(&self, _: NetworkRequest) -> RpcResult<NetworkResponse> {
        Ok(NetworkResponse {
            network: self.state.cli().network.to_string(),
        })
    }

    async fn height_call(&self, _: HeightRequest) -> RpcResult<HeightResponse> {
        let state = self.state.lock_guard().await;

        Ok(HeightResponse {
            height: state.chain.tip().kernel.header.height,
        })
    }

    async fn tip_digest_call(&self, _: TipDigestRequest) -> RpcResult<TipDigestResponse> {
        let state = self.state.lock_guard().await;
        let block = state.chain.tip();

        Ok(TipDigestResponse {
            digest: block.hash(),
        })
    }

    async fn tip_call(&self, _: TipRequest) -> RpcResult<TipResponse> {
        let state = self.state.lock_guard().await;
        let block = state.chain.tip();

        Ok(TipResponse {
            block: block.into(),
        })
    }

    async fn tip_proof_call(&self, _: TipProofRequest) -> RpcResult<TipProofResponse> {
        let state = self.state.lock_guard().await;
        let proof = &state.chain.tip().proof;

        Ok(TipProofResponse {
            proof: neptune_rpc_api::model::block::rpc_block_proof_from(proof),
        })
    }

    async fn tip_kernel_call(&self, _: TipKernelRequest) -> RpcResult<TipKernelResponse> {
        let state = self.state.lock_guard().await;
        let kernel = &state.chain.tip().kernel;

        Ok(TipKernelResponse {
            kernel: kernel.into(),
        })
    }

    async fn tip_header_call(&self, _: TipHeaderRequest) -> RpcResult<TipHeaderResponse> {
        let state = self.state.lock_guard().await;

        Ok(TipHeaderResponse {
            header: state.chain.tip().header().into(),
        })
    }

    async fn tip_body_call(&self, _: TipBodyRequest) -> RpcResult<TipBodyResponse> {
        let state = self.state.lock_guard().await;

        Ok(TipBodyResponse {
            body: state.chain.tip().body().into(),
        })
    }

    async fn tip_transaction_kernel_call(
        &self,
        _: TipTransactionKernelRequest,
    ) -> RpcResult<TipTransactionKernelResponse> {
        let state = self.state.lock_guard().await;

        Ok(TipTransactionKernelResponse {
            kernel: state.chain.tip().body().transaction_kernel().into(),
        })
    }

    async fn tip_announcements_call(
        &self,
        _: TipAnnouncementsRequest,
    ) -> RpcResult<TipAnnouncementsResponse> {
        let state = self.state.lock_guard().await;

        Ok(TipAnnouncementsResponse {
            announcements: state
                .chain
                .tip()
                .body()
                .transaction_kernel()
                .announcements
                .iter()
                .map(|a| a.clone().into())
                .collect(),
        })
    }

    async fn get_block_digest_call(
        &self,
        request: GetBlockDigestRequest,
    ) -> RpcResult<GetBlockDigestResponse> {
        let state = self.state.lock_guard().await;
        let digest = request.selector.as_digest(&state).await;

        Ok(GetBlockDigestResponse { digest })
    }

    async fn get_block_digests_call(
        &self,
        request: GetBlockDigestsRequest,
    ) -> RpcResult<GetBlockDigestsResponse> {
        let state = self.state.lock_guard().await;

        Ok(GetBlockDigestsResponse {
            digests: state
                .chain
                .archival_state()
                .block_height_to_block_digests(request.height.into())
                .await,
        })
    }

    async fn get_block_call(&self, request: GetBlockRequest) -> RpcResult<GetBlockResponse> {
        let state = self.state.lock_guard().await;

        let digest = request.selector.as_digest(&state).await;
        let block = match digest {
            Some(digest) => state
                .chain
                .archival_state()
                .get_block(digest)
                .await
                .unwrap()
                .as_ref()
                .map(RpcBlock::from),
            None => None,
        };

        Ok(GetBlockResponse { block })
    }

    async fn get_block_proof_call(
        &self,
        request: GetBlockProofRequest,
    ) -> RpcResult<GetBlockProofResponse> {
        let state = self.state.lock_guard().await;

        let digest = request.selector.as_digest(&state).await;
        let proof = match digest {
            Some(digest) => state
                .chain
                .archival_state()
                .get_block(digest)
                .await
                .unwrap()
                .as_ref()
                .map(|b| neptune_rpc_api::model::block::rpc_block_proof_from(&b.proof)),
            None => None,
        };

        Ok(GetBlockProofResponse { proof })
    }

    async fn get_block_kernel_call(
        &self,
        request: GetBlockKernelRequest,
    ) -> RpcResult<GetBlockKernelResponse> {
        let state = self.state.lock_guard().await;

        let digest = request.selector.as_digest(&state).await;
        let kernel = match digest {
            Some(digest) => state
                .chain
                .archival_state()
                .get_block(digest)
                .await
                .unwrap()
                .as_ref()
                .map(|b| (&b.kernel).into()),
            None => None,
        };

        Ok(GetBlockKernelResponse { kernel })
    }

    async fn get_block_header_call(
        &self,
        request: GetBlockHeaderRequest,
    ) -> RpcResult<GetBlockHeaderResponse> {
        let state = self.state.lock_guard().await;

        let digest = request.selector.as_digest(&state).await;
        let header = match digest {
            Some(digest) => state
                .chain
                .archival_state()
                .get_block(digest)
                .await
                .unwrap()
                .as_ref()
                .map(|b| b.header().into()),
            None => None,
        };

        Ok(GetBlockHeaderResponse { header })
    }

    async fn get_block_body_call(
        &self,
        request: GetBlockBodyRequest,
    ) -> RpcResult<GetBlockBodyResponse> {
        let state = self.state.lock_guard().await;

        let digest = request.selector.as_digest(&state).await;
        let body = match digest {
            Some(digest) => state
                .chain
                .archival_state()
                .get_block(digest)
                .await
                .unwrap()
                .as_ref()
                .map(|b| b.body().into()),
            None => None,
        };

        Ok(GetBlockBodyResponse { body })
    }

    async fn get_block_transaction_kernel_call(
        &self,
        request: GetBlockTransactionKernelRequest,
    ) -> RpcResult<GetBlockTransactionKernelResponse> {
        let state = self.state.lock_guard().await;

        let digest = request.selector.as_digest(&state).await;
        let kernel = match digest {
            Some(digest) => state
                .chain
                .archival_state()
                .get_block(digest)
                .await
                .unwrap()
                .as_ref()
                .map(|b| b.body().transaction_kernel().into()),
            None => None,
        };

        Ok(GetBlockTransactionKernelResponse { kernel })
    }

    async fn get_block_announcements_call(
        &self,
        request: GetBlockAnnouncementsRequest,
    ) -> RpcResult<GetBlockAnnouncementsResponse> {
        let state = self.state.lock_guard().await;

        let digest = request.selector.as_digest(&state).await;
        let announcements = match digest {
            Some(digest) => state
                .chain
                .archival_state()
                .get_block(digest)
                .await
                .unwrap()
                .as_ref()
                .map(|b| {
                    b.body()
                        .transaction_kernel()
                        .announcements
                        .iter()
                        .map(|a| a.clone().into())
                        .collect::<Vec<_>>()
                }),
            None => None,
        };

        Ok(GetBlockAnnouncementsResponse { announcements })
    }

    async fn is_block_canonical_call(
        &self,
        request: IsBlockCanonicalRequest,
    ) -> RpcResult<IsBlockCanonicalResponse> {
        let state = self.state.lock_guard().await;

        let block_hash = request.digest;
        let is_canonical = state
            .chain
            .archival_state()
            .block_belongs_to_canonical_chain(block_hash)
            .await;

        Ok(IsBlockCanonicalResponse {
            canonical: is_canonical,
        })
    }

    async fn get_utxo_digest_call(
        &self,
        request: GetUtxoDigestRequest,
    ) -> RpcResult<GetUtxoDigestResponse> {
        let state = self.state.lock_guard().await;
        let aocl = &state.chain.archival_state().archival_mutator_set.ams().aocl;

        Ok(GetUtxoDigestResponse {
            digest: aocl.try_get_leaf(request.leaf_index).await,
        })
    }

    async fn find_utxo_origin_call(
        &self,
        request: FindUtxoOriginRequest,
    ) -> RpcResult<FindUtxoOriginResponse> {
        let allowed_search_depth = if self.unrestricted {
            request.search_depth
        } else {
            Some(request.search_depth.unwrap_or(100).min(100))
        };

        let state = self.state.lock_guard().await;
        let block = state
            .chain
            .archival_state()
            .find_canonical_block_with_output(request.addition_record.into(), allowed_search_depth)
            .await;

        Ok(FindUtxoOriginResponse {
            block: block.map(|block| block.hash()),
        })
    }

    async fn utxo_origin_from_absolute_indices_call(
        &self,
        request: UtxoOriginFromAbsoluteIndicesRequest,
    ) -> RpcResult<UtxoOriginFromAbsoluteIndicesResponse> {
        let got = request.absolute_index_sets.len();
        if got > MAX_UTXO_ORIGIN_ABSOLUTE_INDEX_SETS {
            return Err(RpcError::TooManyAbsoluteIndexSets {
                max: MAX_UTXO_ORIGIN_ABSOLUTE_INDEX_SETS,
                got,
            });
        }

        let state = self.state.lock_guard().await;
        let block_infos = state
            .chain
            .archival_state()
            .utxo_origin_blocks_from_absolute_index_sets(request.absolute_index_sets)
            .await
            .map_err(|_| RpcError::Server(JsonError::InvalidParams))?
            .into_iter()
            .map(
                |(block_hash, header, min_aocl_index, max_aocl_index)| BlockAoclInfo {
                    header: RpcBlockHeader::from(&header),
                    block_hash,
                    min_aocl_index,
                    max_aocl_index,
                },
            )
            .collect();

        Ok(UtxoOriginFromAbsoluteIndicesResponse { block_infos })
    }

    async fn are_bloom_indices_set_call(
        &self,
        request: AreBloomIndicesSetRequest,
    ) -> RpcResult<AreBloomIndicesSetResponse> {
        Ok(AreBloomIndicesSetResponse {
            are_set: self
                .state
                .lock_guard()
                .await
                .chain
                .archival_state()
                .archival_mutator_set
                .ams()
                .absolute_index_set_was_applied(request.absolute_index_set)
                .await,
        })
    }

    async fn batch_are_bloom_indices_set_call(
        &self,
        request: BatchAreBloomIndicesSetRequest,
    ) -> RpcResult<BatchAreBloomIndicesSetResponse> {
        let got = request.absolute_index_sets.len();
        if got > MAX_BATCH_ARE_BLOOM_INDICES_SET_INDEX_SETS {
            return Err(RpcError::TooManyAbsoluteIndexSets {
                max: MAX_BATCH_ARE_BLOOM_INDICES_SET_INDEX_SETS,
                got,
            });
        }

        // Acquire the state lock once for the whole batch — instead of once per
        // index set, as repeated single-set requests would — and evaluate every
        // index set against the same archival mutator set snapshot.
        let state = self.state.lock_guard().await;
        let ams = state.chain.archival_state().archival_mutator_set.ams();

        let mut are_set = Vec::with_capacity(request.absolute_index_sets.len());
        for absolute_index_set in request.absolute_index_sets {
            are_set.push(ams.absolute_index_set_was_applied(absolute_index_set).await);
        }

        Ok(BatchAreBloomIndicesSetResponse { are_set })
    }

    async fn circulating_supply_call(
        &self,
        _request: CirculatingSupplyRequest,
    ) -> RpcResult<CirculatingSupplyResponse> {
        Ok(CirculatingSupplyResponse {
            amount: self
                .state
                .lock_guard()
                .await
                .chain
                .archival_state()
                .circulating_supply()
                .await
                .into(),
        })
    }

    async fn max_supply_call(&self, _request: MaxSupplyRequest) -> RpcResult<MaxSupplyResponse> {
        Ok(MaxSupplyResponse {
            amount: self
                .state
                .lock_guard()
                .await
                .chain
                .archival_state()
                .max_supply()
                .await
                .into(),
        })
    }

    async fn burned_supply_call(
        &self,
        _request: BurnedSupplyRequest,
    ) -> RpcResult<BurnedSupplyResponse> {
        Ok(BurnedSupplyResponse {
            amount: self
                .state
                .lock_guard()
                .await
                .chain
                .archival_state()
                .burned_supply()
                .await
                .into(),
        })
    }

    /* wallet */
    async fn validate_address_call(
        &self,
        request: ValidateAddressRequest,
    ) -> RpcResult<ValidateAddressResponse> {
        use neptune_wallet::address::ReceivingAddress;

        let network = self.state.cli().network;
        let Some(addr) = ReceivingAddress::from_bech32m(&request.address_string, network).ok()
        else {
            return Ok(ValidateAddressResponse {
                address_type: None,
                receiver_identifier: None,
                announcement_flags: None,
            });
        };

        let key_type: KeyType = (&addr).into();
        let address_type = Some(key_type.to_string());
        let receiver_identifier = Some(addr.receiver_identifier().value());
        let announcement_flags: Option<AnnouncementFlag> = Some((&addr).into());

        Ok(ValidateAddressResponse {
            address_type,
            receiver_identifier,
            announcement_flags,
        })
    }

    async fn validate_coins_amount_call(
        &self,
        request: ValidateCoinsAmountRequest,
    ) -> RpcResult<ValidateCoinsAmountResponse> {
        use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;

        let Ok(amount) = NativeCurrencyAmount::coins_from_str(&request.amount_string) else {
            return Ok(ValidateCoinsAmountResponse { amount: None });
        };

        if amount.is_negative() {
            return Ok(ValidateCoinsAmountResponse { amount: None });
        }

        Ok(ValidateCoinsAmountResponse {
            amount: Some(amount.into()),
        })
    }

    async fn validate_nau_amount_call(
        &self,
        request: ValidateNauAmountRequest,
    ) -> RpcResult<ValidateNauAmountResponse> {
        use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;

        let Ok(num_naus) = request.nau_string.parse::<i128>() else {
            return Ok(ValidateNauAmountResponse { amount: None });
        };

        if num_naus.is_negative() {
            return Ok(ValidateNauAmountResponse { amount: None });
        }

        if num_naus > NativeCurrencyAmount::MAX_NAU {
            return Ok(ValidateNauAmountResponse { amount: None });
        }

        Ok(ValidateNauAmountResponse {
            amount: Some(NativeCurrencyAmount::from_nau(num_naus).into()),
        })
    }

    async fn get_blocks_call(&self, request: GetBlocksRequest) -> RpcResult<GetBlocksResponse> {
        if request.to_height < request.from_height || request.from_height.is_genesis() {
            return Ok(GetBlocksResponse { blocks: Vec::new() });
        }

        let max_blocks = if self.unrestricted { usize::MAX } else { 100 };

        let state = self.state.lock_guard().await;
        let mut blocks = Vec::new();
        let mut height = request.from_height;

        while height <= request.to_height && blocks.len() < max_blocks {
            let block_selector = BlockSelector::Height(height);
            let Some(block_hash) = block_selector.as_digest(&state).await else {
                break;
            };

            // Avoid having to recalculate hash of block proof again, as that's
            // expensive. Use the archival state's full capabilities to get the
            // hashed proof from its state.
            let Some((block, proof_digest)) = state
                .chain
                .archival_state()
                .get_block_kernel_with_proof_digest(block_hash)
                .await
                .unwrap()
            else {
                break;
            };

            let block = RpcWalletBlock {
                kernel: (&block).into(),
                proof_leaf: proof_digest
                    .expect("Every block except genesis must have a proof digest leaf"),
            };

            debug_assert_eq!(
                block_hash,
                block.hash(),
                "Conversion to wallet block must preserve block hash"
            );

            blocks.push(block);
            height = height.next();
        }

        Ok(GetBlocksResponse { blocks })
    }

    async fn restore_membership_proof_call(
        &self,
        request: RestoreMembershipProofRequest,
    ) -> RpcResult<RestoreMembershipProofResponse> {
        let got = request.absolute_index_sets.len();
        if got > MAX_RESTORE_MEMBERSHIP_PROOF_INDEX_SETS {
            return Err(RpcError::TooManyAbsoluteIndexSets {
                max: MAX_RESTORE_MEMBERSHIP_PROOF_INDEX_SETS,
                got,
            });
        }
        if got > MAX_RESTRICTED_RESTORE_MEMBERSHIP_PROOF_INDEX_SETS && !self.unrestricted {
            return Err(RpcError::RestoreMembershipProof(
                RestoreMembershipProofError::ExceedsAllowed,
            ));
        }

        // Ensure the read lock is not held too long: do derivation in chunks.
        // All authentication paths in the response must be relative to the same
        // mutator set. So verify that tip does not move in between chunks.
        for _ in 0..RESTORE_MEMBERSHIP_PROOF_MAX_ATTEMPTS {
            let (tip_hash, tip_height, tip_mutator_set) = {
                let state = self.state.lock_guard().await;
                (
                    state.chain.tip_hash(),
                    state.chain.tip_height(),
                    state.chain.tip_mutator_set_after(),
                )
            };

            let mut membership_proofs = Vec::with_capacity(got);
            let mut tip_moved = false;

            for (j, index_sets) in request
                .absolute_index_sets
                .chunks(RESTORE_MEMBERSHIP_PROOF_CHUNK_SIZE)
                .enumerate()
            {
                let state = self.state.lock_guard().await;
                if state.chain.tip_hash() != tip_hash {
                    tip_moved = true;
                    break;
                }

                let ams = state.chain.archival_state().archival_mutator_set.ams();
                for (offset, index_set) in index_sets.iter().enumerate() {
                    match ams
                        .restore_membership_proof_privacy_preserving(*index_set)
                        .await
                    {
                        Ok(msmp) => membership_proofs.push(msmp.into()),
                        Err(err) => {
                            let index = j * RESTORE_MEMBERSHIP_PROOF_CHUNK_SIZE + offset;
                            debug!("Failed to restore MSMP for {index}: {err}");
                            return Err(RpcError::RestoreMembershipProof(
                                RestoreMembershipProofError::Failed(index),
                            ));
                        }
                    }
                }
            }

            if tip_moved {
                continue;
            }

            let snapshot = RpcMsMembershipSnapshot {
                synced_height: tip_height.into(),
                synced_hash: tip_hash,
                membership_proofs,
                synced_mutator_set: (&tip_mutator_set).into(),
            };

            return Ok(RestoreMembershipProofResponse { snapshot });
        }

        Err(RpcError::RestoreMembershipProof(
            RestoreMembershipProofError::TipMoved,
        ))
    }

    async fn submit_transaction_call(
        &self,
        request: SubmitTransactionRequest,
    ) -> RpcResult<SubmitTransactionResponse> {
        let transaction: Transaction = request.transaction.into();
        let network = self.state.cli().network;
        let consensus_rule_set = self.state.lock_guard().await.consensus_rule_set();

        // Which transactions are admitted is policy shared with the peer
        // gossip path; see `tx_admission`.
        let (recent_mutator_sets, lustration_status) = {
            let state = self.state.lock_guard().await;
            (
                state.chain.recent_mutator_sets().clone(),
                state.chain.lustration_status(),
            )
        };

        // Transactions submitted here are not relayed on to us by a peer, so
        // the mempool is not consulted for a duplicate: re-submitting one's own
        // transaction is not an error.
        let already_known = false;

        tx_admission::admissible(
            (&transaction).into(),
            &recent_mutator_sets,
            lustration_status,
            already_known,
            self.now(),
            network,
            consensus_rule_set,
        )
        .await
        .map_err(|rejection| {
            RpcError::SubmitTransaction(match rejection {
                TxAdmissionError::HasCoinbase => SubmitTransactionError::CoinbaseTransaction,
                TxAdmissionError::NegativeFee => SubmitTransactionError::FeeNegative,
                TxAdmissionError::TooOld => SubmitTransactionError::TooOld,
                TxAdmissionError::Retired => SubmitTransactionError::Retired,
                TxAdmissionError::FutureDated => SubmitTransactionError::FutureDated,
                TxAdmissionError::NotConfirmable(_)
                | TxAdmissionError::CannotApplyToMutatorSet
                | TxAdmissionError::SpentSinceSync(_) => SubmitTransactionError::NotConfirmable,
                TxAdmissionError::TooManyInputs
                | TxAdmissionError::TooManyOutputs
                | TxAdmissionError::TooManyAnnouncements => SubmitTransactionError::TooBig,
                TxAdmissionError::Lustration(
                    TransactionLustrationError::MissingLustrationAnnouncement,
                ) => SubmitTransactionError::MissingLustration,
                TxAdmissionError::LustrationsWouldMakeCounterNegative => {
                    SubmitTransactionError::LustrationMakesCounterNegative
                }
                TxAdmissionError::Lustration(_)
                | TxAdmissionError::Invalid
                | TxAdmissionError::AlreadyKnown => SubmitTransactionError::InvalidTransaction,
                TxAdmissionError::NotYetActive | TxAdmissionError::NotSynced => {
                    SubmitTransactionError::NotConfirmable
                }
            })
        })?;

        let response = self
            .to_main_tx
            .send(RPCServerToMain::BroadcastThirdPartyTx(Box::new(
                transaction,
            )))
            .await;

        Ok(SubmitTransactionResponse {
            success: response.is_ok(),
        })
    }

    async fn rescan_announced_call(
        &self,
        request: RescanAnnouncedRequest,
    ) -> RpcResult<RescanAnnouncedResponse> {
        if request.first > request.last {
            return Err(RpcError::BlockRangeError);
        }

        if !self.state.cli().utxo_index {
            return Err(RpcError::UtxoIndexNotPresent);
        }

        let all_keys = self
            .state
            .lock_guard()
            .await
            .wallet_state
            .get_all_known_spending_keys()
            .collect_vec();

        let _ = self
            .to_main_tx
            .send(RPCServerToMain::RescanAnnounced {
                first: request.first,
                last: request.last,
                keys: all_keys,
            })
            .await;

        Ok(RescanAnnouncedResponse {})
    }

    async fn rescan_expected_call(
        &self,
        request: RescanExpectedRequest,
    ) -> RpcResult<RescanExpectedResponse> {
        if request.first > request.last {
            return Err(RpcError::BlockRangeError);
        }

        let _ = self
            .to_main_tx
            .send(RPCServerToMain::RescanExpected {
                first: request.first,
                last: request.last,
            })
            .await;

        Ok(RescanExpectedResponse {})
    }

    async fn rescan_outgoing_call(
        &self,
        _request: RescanOutgoingRequest,
    ) -> RpcResult<RescanOutgoingResponse> {
        let _ = self.to_main_tx.send(RPCServerToMain::RescanOutgoing).await;

        Ok(RescanOutgoingResponse {})
    }

    async fn rescan_guesser_rewards_call(
        &self,
        request: RescanGuesserRewardsRequest,
    ) -> RpcResult<RescanGuesserRewardsResponse> {
        if request.first > request.last {
            return Err(RpcError::BlockRangeError);
        }

        let _ = self
            .to_main_tx
            .send(RPCServerToMain::RescanGuesserRewards {
                first: request.first,
                last: request.last,
            })
            .await;

        Ok(RescanGuesserRewardsResponse {})
    }

    async fn derivation_index_call(
        &self,
        request: DerivationIndexRequest,
    ) -> RpcResult<DerivationIndexResponse> {
        let counter = self
            .state
            .lock_guard()
            .await
            .wallet_state
            .key_counter(request.key_type);
        let derivation_index = counter
            .checked_sub(1)
            .ok_or(RpcError::WalletKeyCounterIsZero)?;
        Ok(DerivationIndexResponse { derivation_index })
    }

    async fn set_derivation_index_call(
        &self,
        request: SetDerivationIndexRequest,
    ) -> RpcResult<SetDerivationIndexResponse> {
        let wallet_state = &self.state.lock_guard().await.wallet_state;
        let current_counter = wallet_state.key_counter(request.key_type);
        let current_derivation_index = current_counter.saturating_sub(1);
        let max_derivation_index = current_derivation_index + MAX_DERIVATION_INDEX_BUMP;

        if current_derivation_index > request.derivation_index {
            return Err(RpcError::InvalidDerivationIndexRange(
                current_derivation_index,
                max_derivation_index,
            ));
        }
        if request.derivation_index > max_derivation_index {
            return Err(RpcError::InvalidDerivationIndexRange(
                current_derivation_index,
                max_derivation_index,
            ));
        }

        let _ = self
            .to_main_tx
            .send(RPCServerToMain::BumpKeyDerivationIndex(
                request.key_type,
                request.derivation_index,
            ))
            .await;

        Ok(SetDerivationIndexResponse {})
    }

    async fn generate_address_call(
        &self,
        request: GenerateAddressRequest,
    ) -> RpcResult<GenerateAddressResponse> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .to_main_tx
            .send(RPCServerToMain::GenerateNewAddress {
                key_type: request.key_type,
                return_channel: tx,
            })
            .await;

        let network = self.state.cli().network;
        let address = rx
            .await
            .expect("Main loop shouldn't crash")
            .to_bech32m(network)
            .expect("Must be able to encode address from own wallet as bech32");
        Ok(GenerateAddressResponse { address })
    }

    async fn incoming_history_call(
        &self,
        request: IncomingHistoryRequest,
    ) -> RpcResult<IncomingHistoryResponse> {
        let state = self.state.lock_guard().await;
        let network = state.cli().network;

        let mutxos = state.wallet_state.wallet_db.monitored_utxos();
        let mutxos = mutxos.stream_values().await;
        futures::pin_mut!(mutxos);

        let archive = state.chain.archival_state();

        let matches_filter = async |mutxo: &MonitoredUtxo| {
            let confirmed_block_hash = mutxo.confirmed_in_block.0;
            let confirmed_height = mutxo.confirmed_in_block.2;
            let is_canonical = archive
                .is_canonical_block(confirmed_block_hash, confirmed_height)
                .await;
            let matches_filter = request
                .aocl_leaf_index
                .is_none_or(|q| mutxo.aocl_leaf_index == q)
                && request
                    .output
                    .is_none_or(|q| mutxo.addition_record() == q.into())
                && request
                    .receiver_preimage
                    .is_none_or(|q| mutxo.receiver_preimage == q)
                && request
                    .receiver_digest
                    .is_none_or(|q| mutxo.receiver_preimage.hash() == q)
                && request
                    .lock_script_hash
                    .is_none_or(|q| mutxo.utxo.lock_script_hash() == q)
                && request
                    .sender_randomness
                    .is_none_or(|q| mutxo.sender_randomness == q)
                && request
                    .confirmed_height
                    .is_none_or(|q| confirmed_height == q)
                && request
                    .confirmed_block_hash
                    .is_none_or(|q| confirmed_block_hash == q)
                && (request.include_orphaned || is_canonical);

            (matches_filter, is_canonical)
        };

        let limit = request.max_num_elements.unwrap_or(100).min(1000) as usize;
        let page = request.page.unwrap_or(0);
        let offset = (page * limit as u64) as usize;
        let mut matching_incoming = Vec::new();
        let mut i = 0;

        let lock_script_hash_to_address: HashMap<Digest, ReceivingAddress> = state
            .wallet_state
            .get_all_known_addressable_spending_keys()
            .map(|x| (x.lock_script_hash(), x.to_address()))
            .collect();
        while let Some(mutxo) = mutxos.next().await {
            let (matches_filter, is_canonical) = matches_filter(&mutxo).await;
            if !matches_filter {
                continue;
            }

            i += 1;

            if i <= offset {
                continue;
            }

            if i > offset + limit {
                break;
            }

            let confirmation_block = mutxo.confirmed_in_block.0;

            let mutxo_addition_record = mutxo.addition_record();
            let block_outputs = archive
                .get_addition_record_indices_for_block(confirmation_block)
                .await;

            // Find the index into the block's list of outputs where the output
            // was inserted. Can be done *without* loading the block from disk.
            let output_index_in_block = block_outputs.and_then(|x| {
                let min_leaf_index = x.values().map(|x| x.unwrap_or_default());
                let min_leaf_index = min_leaf_index
                    .into_iter()
                    .min()
                    .expect("Block must have at least one output");
                x.get(&mutxo_addition_record)
                    .expect("Block must contain UTXO registered by wallet.")
                    .map(|x| x - min_leaf_index)
            });
            let output_index_in_block = output_index_in_block
                .map(|x| u32::try_from(x).expect("Can't have billions of outputs in a block"));

            let lock_script_hash = mutxo.utxo.lock_script_hash();
            let receiving_address = lock_script_hash_to_address
                .get(&lock_script_hash)
                .map(|address| address.to_bech32m(network).unwrap());
            let incoming_utxo = ReceivedTransactionOutput {
                aocl_leaf_index: mutxo.aocl_leaf_index,
                addition_record: mutxo_addition_record.into(),
                utxo: mutxo.utxo.into(),
                receiver_preimage: mutxo.receiver_preimage,
                sender_randomness: mutxo.sender_randomness,
                confirmed_timestamp: mutxo.confirmed_in_block.1,
                confirmed_block: confirmation_block,
                confirmed_height: mutxo.confirmed_in_block.2,
                receiving_address,
                canonical: is_canonical,
                output_index: output_index_in_block,
            };

            matching_incoming.push(incoming_utxo);
        }

        Ok(IncomingHistoryResponse {
            outputs: matching_incoming,
        })
    }

    async fn outgoing_history_call(
        &self,
        request: OutgoingHistoryRequest,
    ) -> RpcResult<OutgoingHistoryResponse> {
        let state = self.state.lock_guard().await;

        let aocl = &state.chain.archival_state().archival_mutator_set.ams().aocl;
        let matches_filter = |tx: &SentTransaction| {
            request
                .sender_randomness
                .is_none_or(|q| tx.tx_outputs.iter().any(|o| o.sender_randomness() == q))
                && request
                    .receiver_digest
                    .is_none_or(|q| tx.tx_outputs.iter().any(|o| o.receiver_digest() == q))
                && request.output_lock_script_hash.is_none_or(|q| {
                    tx.tx_outputs
                        .iter()
                        .any(|o| o.utxo().lock_script_hash() == q)
                })
                && request.output.is_none_or(|q| {
                    tx.tx_outputs
                        .iter()
                        .any(|o| o.addition_record() == q.into())
                })
                && request.timestamp.is_none_or(|q| tx.timestamp == q)
        };

        let network = self.state.cli().network;
        let extract_recipient_address = |tx: &TxOutput| {
            tx.notification_method().receiving_address().map(|addr| {
                addr.to_bech32m(network)
                    .expect("Address stored in DB must be bech32 representable")
            })
        };

        let limit = request.max_num_elements.unwrap_or(100).min(1000) as usize;
        let page = request.page.unwrap_or(0);
        let offset = (page * limit as u64) as usize;

        let wallet_db = &state.wallet_state.wallet_db;
        let sent_txs = wallet_db.sent_transactions();
        let sent_txs = sent_txs.stream_values().await;
        futures::pin_mut!(sent_txs);

        let mut matching_sent = Vec::new();
        let mut i = 0;
        while let Some(tx) = sent_txs.next().await {
            if !matches_filter(&tx) {
                continue;
            }

            i += 1;

            if i <= offset {
                continue;
            }

            if i > offset + limit {
                break;
            }

            let outputs: Vec<InitiatedTransactionOutput> = tx
                .tx_outputs
                .iter()
                .map(|o| InitiatedTransactionOutput {
                    utxo: o.utxo().into(),
                    sender_randomness: o.sender_randomness(),
                    receiver_digest: o.receiver_digest(),
                    notification_medium: o.notification_method().to_string(),
                    is_change: o.is_change(),
                    owned: o.is_owned(),
                    to_address: extract_recipient_address(o),
                })
                .collect();

            let inputs: Vec<InitiatedTransactionInput> = futures::future::join_all(
                tx.tx_inputs.iter().map(|(input_aocl_index, utxo)| async {
                    // Attempt to calculate absolute index set from wallet
                    // database and from archival state.
                    let absolute_index_set = {
                        let addition_record = aocl
                            .try_get_leaf(*input_aocl_index)
                            .await
                            .map(AdditionRecord::new);
                        let strong_key =
                            addition_record.map(|x| StrongUtxoKey::new(x, *input_aocl_index));
                        let input_mutxo = match strong_key {
                            None => None,
                            Some(strong_key) => {
                                wallet_db.monitored_utxo_by_strong_key(&strong_key).await
                            }
                        };
                        input_mutxo.map(|mutxo| mutxo.absolute_indices())
                    };

                    InitiatedTransactionInput {
                        utxo: utxo.to_owned().into(),
                        aocl_leaf_index: *input_aocl_index,
                        absolute_index_set,
                    }
                }),
            )
            .await;

            matching_sent.push(InitiatedTransaction {
                inputs,
                outputs,
                fee: tx.fee.into(),
                timestamp: tx.timestamp,
                tip_when_sent: tx.tip_when_sent,
            });
        }

        let resp = OutgoingHistoryResponse { matching_sent };

        Ok(resp)
    }

    async fn unspent_utxos_call(
        &self,
        _request: UnspentUtxosRequest,
    ) -> RpcResult<UnspentUtxosResponse> {
        let utxos: Vec<RpcCoinWithPossibleTimeLock> = self
            .state
            .lock_guard()
            .await
            .coins_with_possible_timelocks()
            .await
            .into_iter()
            .map(|x| x.into())
            .collect();

        Ok(UnspentUtxosResponse { utxos })
    }

    async fn get_balance_call(&self, request: GetBalanceRequest) -> RpcResult<GetBalanceResponse> {
        let number_of_confirmations = request.number_of_confirmations;
        if number_of_confirmations == 0 {
            return Err(RpcError::BadConfirmationCount);
        }

        let block_height = self.state.lock_guard().await.chain.tip().header().height;
        let threshold_block_height = block_height
            .next()
            .value()
            .checked_sub(u64::from(number_of_confirmations))
            .ok_or(RpcError::BadConfirmationCount)?
            .into();

        let now = self.now();
        let wallet_status = self
            .state
            .lock_guard()
            .await
            .get_wallet_status_for_tip()
            .await;

        let response = GetBalanceResponse {
            confirmed_available: RpcNativeCurrencyAmount::from(
                wallet_status.confirmed_available_balance(threshold_block_height, now),
            ),
            confirmed_total: RpcNativeCurrencyAmount::from(
                wallet_status.confirmed_total_balance(threshold_block_height),
            ),
            unconfirmed_available: RpcNativeCurrencyAmount::from(
                wallet_status.unconfirmed_available_balance(now),
            ),
            unconfirmed_total: RpcNativeCurrencyAmount::from(
                wallet_status.unconfirmed_total_balance(),
            ),
        };

        Ok(response)
    }

    async fn count_sent_transactions_at_block_call(
        &self,
        request: CountSentTransactionsAtBlockRequest,
    ) -> RpcResult<CountSentTransactionsAtBlockResponse> {
        let state = self.state.lock_guard().await;

        let Some(digest) = request.selector.as_digest(&state).await else {
            return Ok(CountSentTransactionsAtBlockResponse { count: 0 });
        };

        let count = state
            .wallet_state
            .count_sent_transactions_at_block(digest)
            .await;

        let response = CountSentTransactionsAtBlockResponse {
            count: count
                .try_into()
                .expect("Cannot have initiated more than u32::MAX transactions"),
        };

        Ok(response)
    }

    async fn send_call(&self, request: SendRequest) -> RpcResult<SendResponse> {
        let network = self.state.cli().network;
        let Ok(to_address) = ReceivingAddress::from_bech32m(&request.to_address, network) else {
            return Err(RpcError::Server(JsonError::Custom {
                code: -32602,
                message: "Invalid address format".to_string(),
                data: None,
            }));
        };

        let notify_self = match request.notify_self {
            Some(notify) => {
                let Ok(notify) = notify.parse::<UtxoNotificationMedium>() else {
                    return Err(RpcError::Server(JsonError::Custom {
                        code: -32602,
                        message: "Invalid notify_self value".to_string(),
                        data: None,
                    }));
                };
                notify
            }
            None => UtxoNotificationMedium::default(),
        };

        let notify_other = match request.notify_other {
            Some(notify) => {
                let Ok(notify) = notify.parse::<UtxoNotificationMedium>() else {
                    return Err(RpcError::Server(JsonError::Custom {
                        code: -32602,
                        message: "Invalid notify_other value".to_string(),
                        data: None,
                    }));
                };
                notify
            }
            None => UtxoNotificationMedium::default(),
        };

        let input_selection_priority = match request.utxo_priority {
            None => InputSelectionPriority::default(),
            Some(priority) => match priority.parse::<InputSelectionPriority>() {
                Ok(priority) => priority,
                Err(err) => {
                    return Err(RpcError::Server(JsonError::Custom {
                        code: -32602,
                        message: err,
                        data: None,
                    }));
                }
            },
        };

        let number_of_confirmations = request.min_input_confirmations.unwrap_or(1);
        if number_of_confirmations == 0 {
            return Err(RpcError::BadConfirmationCount);
        }

        let mut input_selection_policy = InputSelectionPolicy::default()
            .prioritize(input_selection_priority)
            .require_confirmations(number_of_confirmations);
        if let Some(max_num_inputs) = request.max_num_inputs {
            input_selection_policy = input_selection_policy.cap_num_inputs(max_num_inputs);
        }

        let amount: NativeCurrencyAmount = request.amount.into();
        let outputs: Vec<OutputFormat> = vec![OutputFormat::AddressAndAmountAndMedium(
            to_address,
            amount,
            notify_other,
        )];

        // Main loop *must* bump derivation counter for change to be registered
        // by wallet. Shouldn't be done here since the RPC server may not change
        // state.
        let change_key = self
            .state
            .lock_guard()
            .await
            .wallet_state
            .future_change_key();
        let change_policy = ChangePolicy::RecoverToProvidedKey {
            key: Arc::new(change_key),
            medium: notify_self,
        };
        let fee: NativeCurrencyAmount = request.fee.into();
        let transparent = false;
        let now = self.now();

        // Do *not* hold any lock here as tx initiator grabs its own locks.
        // Holding locks here can lead to deadlocks.
        let tx_creation_artifacts = self
            .state
            .api()
            .tx_initiator()
            .construct_transaction_immutable_state(
                outputs,
                change_policy,
                fee,
                now,
                transparent,
                input_selection_policy,
            )
            .await;
        let transaction = match tx_creation_artifacts {
            Ok(tx_creation_artifacts) => tx_creation_artifacts,
            Err(err) => return Err(RpcError::SendError(format!("{err}"))),
        };

        let contains_lustrations = transaction.details().contains_lustrations();
        if contains_lustrations && !request.accept_lustrations {
            return Err(RpcError::TransactionRequiresLustration);
        }

        // Notice that transaction has *not* yet been inserted into the mempool.
        // So that must happen in the main loop.
        let kernel = &transaction.transaction().kernel;
        let tx_inputs = kernel.inputs.iter().map(|x| x.absolute_indices).collect();
        let tx_outputs = kernel.outputs.iter().copied().map(|x| x.into()).collect();
        let transaction_kernel_id = kernel.txid();
        let unowned_offchain_notifications = transaction.unowned_offchain_notifications();
        self.to_main_tx
            .send(RPCServerToMain::RecordAndBroadcastOwnTx {
                transaction,
                increment_change_key_counter: true,
            })
            .await
            .expect("Main loop must still be running");

        let resp = SendResponse {
            transaction_kernel_id: transaction_kernel_id.into(),
            inputs: tx_inputs,
            outputs: tx_outputs,
            unowned_offchain_notifications: unowned_offchain_notifications
                .into_iter()
                .map(|x| RpcPrivateNotificationData::from_private_notification_data(x, network))
                .collect(),
            contains_lustrations,
        };

        Ok(resp)
    }

    async fn claim_utxo_call(&self, request: ClaimUtxoRequest) -> RpcResult<ClaimUtxoResponse> {
        let claim_utxo_data = match self
            .state
            .lock_guard()
            .await
            .claim_utxo(request.ciphertext, request.max_search_depth)
            .await
        {
            Ok(Some(claim)) => claim,
            Ok(None) => return Ok(ClaimUtxoResponse { new: false }),
            Err(err) => return Err(RpcError::CannotClaimUtxo(err.to_string())),
        };

        if claim_utxo_data.has_expected_utxo {
            // UTXO was already registered as an expected UTXO by the wallet.
            return Ok(ClaimUtxoResponse { new: false });
        }

        self.to_main_tx
            .send(RPCServerToMain::ClaimUtxo(Box::new(claim_utxo_data)))
            .await
            .expect("Main loop must still be running");

        Ok(ClaimUtxoResponse { new: true })
    }

    /* Mining */
    async fn get_block_template_call(
        &self,
        request: GetBlockTemplateRequest,
    ) -> RpcResult<GetBlockTemplateResponse> {
        let network = self.state.cli().network;
        let address = ReceivingAddress::from_bech32m(&request.guesser_address, network)
            .map_err(|_| RpcError::InvalidAddress)?;

        let (maybe_proposal, tip_header) = {
            let global_state = self.state.lock_guard().await;
            let proposal = global_state.mining_state.block_proposal.map(|p| p.clone());
            let tip_header = *global_state.chain.tip().header();
            (proposal, tip_header)
        };

        let Some(mut proposal) = maybe_proposal else {
            return Ok(GetBlockTemplateResponse { template: None });
        };

        let consensus_rules = ConsensusRuleSet::infer_from(network, proposal.header().height);
        let difficulty = if consensus_rules.use_parent_difficulty() {
            tip_header.difficulty
        } else {
            proposal.header().difficulty
        };

        proposal.set_header_guesser_data(address.into());

        let template = RpcBlockTemplate {
            block: RpcBlock::from(&proposal),
            metadata: RpcBlockTemplateMetadata::new(&proposal, difficulty),
        };

        Ok(GetBlockTemplateResponse {
            template: Some(template),
        })
    }

    async fn submit_block_call(
        &self,
        request: SubmitBlockRequest,
    ) -> RpcResult<SubmitBlockResponse> {
        let mut template: Block = request.template.into();

        let network = self.state.cli().network;
        let tip = self.state.lock_guard().await.chain.tip().clone();

        // The block comes from an external source, so it needs to be checked
        // for validity. Both checks run *after* the pow solution is inserted.
        template.set_header_pow(request.pow.into());

        if !template.has_proof_of_work(network, tip.header()) {
            return Err(RpcError::SubmitBlock(SubmitBlockError::InsufficientWork));
        }

        if !template.is_valid(&tip, self.now(), network).await {
            return Err(RpcError::SubmitBlock(SubmitBlockError::InvalidBlock));
        }

        // No time to waste! Inform main_loop!
        let solution = Box::new(template);
        let success = self
            .to_main_tx
            .send(RPCServerToMain::ProofOfWorkSolution(solution))
            .await
            .is_ok();

        Ok(SubmitBlockResponse { success })
    }

    async fn set_coinbase_tx_call(
        &self,
        request: SetCoinbaseTxRequest,
    ) -> RpcResult<SetCoinbaseTxResponse> {
        // The transaction replaces this node's block reward.
        if !self.unrestricted {
            return Err(RpcError::RestrictedAccess);
        }

        let coinbase_tx = request
            .tx
            .map(PrimitiveWitness::try_from)
            .transpose()
            .map_err(RpcError::MalformedPrimitiveWitness)?;

        let next_height = self
            .state
            .lock_guard()
            .await
            .chain
            .tip()
            .header()
            .height
            .next();
        if coinbase_tx.is_some()
            && !ConsensusRuleSet::allows_coinbase_inputs(self.state.cli().network, next_height)
        {
            return Err(RpcError::CoinbaseInputsNotAllowed);
        }

        // Validating runs every lock script and type script, so it happens
        // before the state lock is taken.
        let coinbase_tx = match coinbase_tx {
            Some(witness) => Some(
                ValidCoinbaseTx::try_new(witness)
                    .await
                    .map_err(|error| RpcError::InvalidCoinbaseTx(error.to_string()))?,
            ),
            None => None,
        };

        let mut state = self.state.clone();
        state
            .lock_guard_mut()
            .await
            .mining_state
            .set_coinbase_tx(coinbase_tx);

        Ok(SetCoinbaseTxResponse {})
    }

    /* Utxoindex */

    async fn block_heights_by_flags_call(
        &self,
        request: BlockHeightsByFlagsRequest,
    ) -> RpcResult<BlockHeightsByFlagsResponse> {
        let announcement_flags: HashSet<_> = request.announcement_flags.into_iter().collect();
        let heights = self
            .state
            .lock_guard()
            .await
            .chain
            .archival_state()
            .utxo_index
            .as_ref()
            .expect("Utxo index namespace can only be active when UTXO index is present")
            .blocks_by_announcement_flags(&announcement_flags)
            .await;

        let block_heights = BlockHeightsByFlagsResponse {
            block_heights: heights.into_iter().collect(),
        };

        Ok(block_heights)
    }

    async fn block_heights_by_addition_records_call(
        &self,
        request: BlockHeightsByAdditionRecordsRequest,
    ) -> RpcResult<BlockHeightsByAdditionRecordsResponse> {
        let addition_records: HashSet<AdditionRecord> = request
            .addition_records
            .into_iter()
            .map(|x| x.into())
            .collect();

        let block_heights = self
            .state
            .lock_guard()
            .await
            .chain
            .archival_state()
            .addition_records_to_block_height(addition_records)
            .await
            .expect("Utxo index namespace can only be active when UTXO index is present");

        let block_heights = BlockHeightsByAdditionRecordsResponse {
            block_heights: block_heights.into_iter().collect(),
        };

        Ok(block_heights)
    }

    async fn block_heights_by_absolute_index_sets_call(
        &self,
        request: BlockHeightsByAbsoluteIndexSetsRequest,
    ) -> RpcResult<BlockHeightsByAbsoluteIndexSetsResponse> {
        let absolute_index_sets: HashSet<AbsoluteIndexSet> =
            request.absolute_index_sets.into_iter().collect();

        let block_heights = self
            .state
            .lock_guard()
            .await
            .chain
            .archival_state()
            .absolute_index_sets_to_block_heights(absolute_index_sets)
            .await
            .expect("Utxo index namespace can only be active when UTXO index is present");

        let block_heights = BlockHeightsByAbsoluteIndexSetsResponse {
            block_heights: block_heights.into_iter().collect(),
        };

        Ok(block_heights)
    }

    async fn was_mined_call(&self, request: WasMinedRequest) -> RpcResult<WasMinedResponse> {
        if request.addition_records.is_empty() && request.absolute_index_sets.is_empty() {
            return Err(RpcError::EmptyFilteringConditions);
        }

        let addition_records = request
            .addition_records
            .into_iter()
            .map(|x| x.into())
            .collect();
        let absolute_index_sets = request.absolute_index_sets.into_iter().collect();

        let blocks = self
            .state
            .lock_guard()
            .await
            .chain
            .archival_state()
            .canonical_block_heights_with_puts(absolute_index_sets, addition_records)
            .await
            .expect("UTXO index namespace is only active if UTXO index is maintained");

        let res = WasMinedResponse {
            block_heights: blocks.into_iter().collect(),
        };

        Ok(res)
    }

    /* Mempool */

    async fn transactions_call(&self, _: TransactionsRequest) -> RpcResult<TransactionsResponse> {
        let transactions = self
            .state
            .lock_guard()
            .await
            .mempool()
            .fee_density_iter()
            .map(|(txkid, _)| txkid.into())
            .collect();

        Ok(TransactionsResponse { transactions })
    }

    async fn get_transaction_kernel_call(
        &self,
        request: GetTransactionKernelRequest,
    ) -> RpcResult<GetTransactionKernelResponse> {
        let transaction = self
            .state
            .lock_guard()
            .await
            .mempool()
            .get(request.id.into())
            .cloned();

        Ok(GetTransactionKernelResponse {
            kernel: transaction.map(|t| (&t.kernel).into()),
        })
    }

    async fn get_transaction_proof_call(
        &self,
        request: GetTransactionProofRequest,
    ) -> RpcResult<GetTransactionProofResponse> {
        let transaction = self
            .state
            .lock_guard()
            .await
            .mempool()
            .get(request.id.into())
            .cloned();

        Ok(GetTransactionProofResponse {
            proof: transaction.and_then(|t| match t.proof {
                // Proofs of witness-backed transactions shouldn't be exposed.
                TransactionProof::Witness(_) => None,

                // unwrap is OK due to above guard that tx proof is not of
                // witness type.
                other => Some(other.try_into().unwrap()),
            }),
        })
    }

    async fn get_transactions_by_addition_records_call(
        &self,
        request: GetTransactionsByAdditionRecordsRequest,
    ) -> RpcResult<GetTransactionsByAdditionRecordsResponse> {
        let addition_records = request
            .addition_records
            .into_iter()
            .map(|x| x.into())
            .collect();
        let transactions = self
            .state
            .lock_guard()
            .await
            .mempool()
            .with_matching_addition_records(&addition_records);

        let transactions = transactions
            .into_iter()
            .map(|(tx_kernel, queue_order)| {
                TransactionKernelWithPriority::new(
                    &tx_kernel,
                    queue_order.map(|order| {
                        u32::try_from(order)
                            .expect("Cannot have more than u32::MAX transactions in mempool")
                    }),
                )
            })
            .collect_vec();
        let transactions = GetTransactionsByAdditionRecordsResponse { transactions };

        Ok(transactions)
    }

    async fn get_transactions_by_absolute_index_sets_call(
        &self,
        request: GetTransactionsByAbsoluteIndexSetsRequest,
    ) -> RpcResult<GetTransactionsByAbsoluteIndexSetsResponse> {
        let absolute_index_sets = request.absolute_index_sets.into_iter().collect();
        let transactions = self
            .state
            .lock_guard()
            .await
            .mempool()
            .with_matching_absolute_index_sets(&absolute_index_sets);

        let transactions = transactions
            .into_iter()
            .map(|(tx_kernel, queue_order)| {
                TransactionKernelWithPriority::new(
                    &tx_kernel,
                    queue_order.map(|order| {
                        u32::try_from(order)
                            .expect("Cannot have more than u32::MAX transactions in mempool")
                    }),
                )
            })
            .collect_vec();
        let transactions = GetTransactionsByAbsoluteIndexSetsResponse { transactions };

        Ok(transactions)
    }

    async fn best_transaction_for_next_block_call(
        &self,
        _: BestTransactionForNextBlockRequest,
    ) -> RpcResult<BestTransactionForNextBlockResponse> {
        let network = self.state.cli().network;
        let state = self.state.lock_guard().await;
        let next_block_height = state.chain.tip().header().height.next();
        let consensus_rule_set = ConsensusRuleSet::infer_from(network, next_block_height);
        let tx = state.mempool().get_transactions_for_block_composition(
            consensus_rule_set,
            network,
            usize::MAX,
            Some(1),
            self.state.cli().min_fee_per_swbf_leaf,
        );
        drop(state);
        let tx = tx.first();
        let tx = BestTransactionForNextBlockResponse {
            transaction: tx.map(|tx| (&tx.kernel).into()),
        };

        Ok(tx)
    }

    async fn ban_call(&self, request: BanRequest) -> RpcResult<BanResponse> {
        if !self.unrestricted {
            return Err(RpcError::RestrictedAccess);
        }

        let _ = self
            .to_main_tx
            .send(RPCServerToMain::Ban(request.address))
            .await;

        Ok(BanResponse {})
    }

    async fn unban_call(&self, request: UnbanRequest) -> RpcResult<UnbanResponse> {
        if !self.unrestricted {
            return Err(RpcError::RestrictedAccess);
        }

        let _ = self
            .to_main_tx
            .send(RPCServerToMain::Unban(request.address))
            .await;

        Ok(UnbanResponse {})
    }

    async fn unban_all_call(&self, _request: UnbanAllRequest) -> RpcResult<UnbanAllResponse> {
        if !self.unrestricted {
            return Err(RpcError::RestrictedAccess);
        }

        let _ = self.to_main_tx.send(RPCServerToMain::UnbanAll).await;

        Ok(UnbanAllResponse {})
    }

    async fn dial_call(&self, request: DialRequest) -> RpcResult<DialResponse> {
        if !self.unrestricted {
            return Err(RpcError::RestrictedAccess);
        }

        let _ = self
            .to_main_tx
            .send(RPCServerToMain::Dial(request.address))
            .await;

        Ok(DialResponse {})
    }

    async fn probe_nat_call(&self, _request: ProbeNatRequest) -> RpcResult<ProbeNatResponse> {
        if !self.unrestricted {
            return Err(RpcError::RestrictedAccess);
        }

        let _ = self.to_main_tx.send(RPCServerToMain::ProbeNat).await;

        Ok(ProbeNatResponse {})
    }

    async fn reset_relay_reservations_call(
        &self,
        _request: ResetRelayReservationsRequest,
    ) -> RpcResult<ResetRelayReservationsResponse> {
        if !self.unrestricted {
            return Err(RpcError::RestrictedAccess);
        }

        let _ = self
            .to_main_tx
            .send(RPCServerToMain::ResetRelayReservations)
            .await;

        Ok(ResetRelayReservationsResponse {})
    }

    async fn network_overview_call(
        &self,
        _request: NetworkOverviewRequest,
    ) -> RpcResult<NetworkOverviewResponse> {
        if !self.unrestricted {
            return Err(RpcError::RestrictedAccess);
        }

        // Create one-shot channel.
        let (tx, rx) = oneshot::channel();

        // Send one-shot channel to NetworkActor, via main loop.
        let _ = self
            .to_main_tx
            .send(RPCServerToMain::GetNetworkOverview(tx))
            .await;

        // Await receipt.
        let timeout_period = Duration::from_secs(1);
        match tokio::time::timeout(timeout_period, rx).await {
            Ok(Ok(network_overview)) => Ok(NetworkOverviewResponse {
                network_overview: network_overview.into(),
            }),
            Ok(Err(_e)) => Err(RpcError::RxChannel),
            Err(_e) => Err(RpcError::Timeout(timeout_period)),
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub mod tests {
    use std::collections::HashSet;

    use libp2p::Multiaddr;
    use macro_rules_attr::apply;
    use neptune_consensus::block::test_helpers::invalid_block_with_transaction;
    use neptune_consensus::block::test_helpers::invalid_empty_block;
    use neptune_consensus::block::test_helpers::invalid_empty_block_with_announcements;
    use neptune_consensus::block::INITIAL_BLOCK_SUBSIDY;
    use neptune_consensus::block::PREMINE_MAX_SIZE;
    use neptune_consensus::consensus_rule_set::ConsensusRuleSet;
    use neptune_consensus::proof_abstractions::tx_proving_capability::TxProvingCapability;
    use neptune_consensus::transaction::announcement::Announcement;
    use neptune_consensus::transaction::test_helpers::make_plenty_mock_transaction_supported_by_primitive_witness;
    use neptune_consensus::transaction::test_helpers::txkernel;
    use neptune_consensus::transaction::utxo::Utxo;
    use neptune_consensus::transaction::Transaction;
    use neptune_consensus::transaction::TransactionProof;
    use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;
    use neptune_mempool::transaction_kernel_id::Txid;
    use neptune_mempool::upgrade_priority::UpgradePriority;
    use neptune_mutator_set::removal_record::absolute_index_set::AbsoluteIndexSet;
    use neptune_mutator_set::shared::NUM_TRIALS;
    use neptune_primitives::announcement_flag::AnnouncementFlag;
    use neptune_primitives::block_height::BlockHeight;
    use neptune_primitives::block_height::NUM_BLOCKS_SKIPPED_BECAUSE_REBOOT;
    use neptune_primitives::network::Network;
    use neptune_primitives::timestamp::Timestamp;
    use neptune_rpc_api::api::ops::Namespace;
    use neptune_rpc_api::api::rpc::RpcApi;
    use neptune_rpc_api::api::rpc::RpcError;
    use neptune_rpc_api::api::rpc::MAX_BATCH_ARE_BLOOM_INDICES_SET_INDEX_SETS;
    use neptune_rpc_api::api::rpc::MAX_RESTORE_MEMBERSHIP_PROOF_INDEX_SETS;
    use neptune_rpc_api::model::common::RpcBlockSelector;
    use neptune_rpc_api::model::message::BlockHeightsByFlagsRequest;
    use neptune_rpc_api::model::mining::template::RpcBlockTemplate;
    use neptune_wallet::address::KeyType;
    use neptune_wallet::wallet_entropy::WalletEntropy;
    use num_traits::Zero;
    use strum::IntoEnumIterator;
    use tasm_lib::prelude::Digest;
    use tasm_lib::prelude::Tip5;
    use tasm_lib::triton_vm::prelude::BFieldElement;
    use tasm_lib::twenty_first::bfe;
    use tasm_lib::twenty_first::bfe_vec;
    use tracing_test::traced_test;

    use crate::api::export::OutputFormat;
    use crate::application::config::cli_args;
    use crate::application::json_rpc::server::rpc::RpcServer;
    use crate::application::network::arbitrary::arb_multiaddr;
    use crate::state::mining::block_proposal::BlockProposal;
    use crate::state::transaction::tx_creation_config::TxCreationConfig;
    use crate::state::wallet::wallet_status::SyncedUtxo;
    use crate::tests::shared::blocks::fake_valid_deterministic_successor;
    use crate::tests::shared::globalstate::mock_genesis_global_state;
    use crate::tests::shared_tokio_runtime;
    use crate::Block;

    async fn test_rpc_server_with_cli_args_and_wallet(
        cli: cli_args::Args,
        wallet: WalletEntropy,
    ) -> RpcServer {
        let global_state_lock = mock_genesis_global_state(2, wallet, cli).await;

        RpcServer::new(global_state_lock, None)
    }

    pub(crate) async fn test_rpc_server_with_cli_args(cli: cli_args::Args) -> RpcServer {
        test_rpc_server_with_cli_args_and_wallet(cli, WalletEntropy::new_random()).await
    }

    pub async fn test_rpc_server() -> RpcServer {
        let mut cli = cli_args::Args::default_with_network(Network::Main);
        cli.tx_proving_capability = Some(TxProvingCapability::ProofCollection);
        test_rpc_server_with_cli_args(cli).await
    }

    #[apply(shared_tokio_runtime)]
    async fn network_is_consistent() {
        let rpc_server = test_rpc_server().await;
        assert_eq!("main", rpc_server.network().await.unwrap().network);
    }

    #[apply(shared_tokio_runtime)]
    async fn height_is_correct() {
        let rpc_server = test_rpc_server().await;
        assert_eq!(
            BlockHeight::genesis(),
            rpc_server.height().await.unwrap().height
        );
    }

    /// Test for the `archival::batchAreBloomIndicesSet` endpoint: a batch query
    /// returns one result per input set, in the same order (duplicates
    /// preserved), and agrees with the single-set `are_bloom_indices_set`
    /// endpoint element-by-element.
    #[apply(shared_tokio_runtime)]
    async fn batch_are_bloom_indices_set_matches_single_set() {
        let mut rpc_cli = cli_args::Args::default_with_network(Network::Testnet(42));
        rpc_cli.tx_proving_capability = Some(TxProvingCapability::ProofCollection);
        let mut rpc_server = test_rpc_server_with_cli_args(rpc_cli).await;
        let network = rpc_server.state.cli().network;

        // Have the devnet wallet spend the premine into the rpc_server's wallet.
        // Once the resulting block is applied, the spent premine input's absolute
        // index set is "set", while the freshly received output's set is not.
        let mut cli = cli_args::Args::default_with_network(network);
        cli.tx_proving_capability = Some(TxProvingCapability::ProofCollection);
        let mut devnet_node =
            mock_genesis_global_state(0, WalletEntropy::devnet_wallet(), cli).await;

        let rpc_address = rpc_server
            .state
            .api()
            .wallet()
            .next_receiving_address(KeyType::Generation)
            .await
            .unwrap();
        let mock_amount = NativeCurrencyAmount::coins_from_str("1").unwrap();
        let devnet_artifacts = devnet_node
            .api_mut()
            .tx_sender_mut()
            .send(
                vec![OutputFormat::AddressAndAmount(rpc_address, mock_amount)],
                Default::default(),
                mock_amount,
                network.launch_date() + Timestamp::months(3),
                true,
            )
            .await
            .unwrap();

        let block_1 = invalid_block_with_transaction(
            &Block::genesis(network),
            devnet_artifacts.transaction().clone(),
        );
        rpc_server.state.set_new_tip(block_1.clone()).await.unwrap();

        // An absolute index set that *is* applied: the spent premine input.
        let applied_set = block_1.kernel.body.transaction_kernel.inputs[0].absolute_indices;

        // An absolute index set that is *not* applied: the unspent UTXO our
        // wallet just received (its indices are only set once it is spent).
        let wallet_status = rpc_server
            .state
            .lock_guard()
            .await
            .get_wallet_status_for_tip()
            .await;
        let SyncedUtxo {
            aocl_leaf_index,
            utxo,
            sender_randomness,
            receiver_preimage,
            ..
        } = &wallet_status.synced_unspent(None).next().unwrap();
        let not_applied_set = AbsoluteIndexSet::compute(
            Tip5::hash(utxo),
            *sender_randomness,
            *receiver_preimage,
            *aocl_leaf_index,
        );

        // Sanity-check the single-set endpoint.
        assert!(
            rpc_server
                .are_bloom_indices_set(applied_set)
                .await
                .unwrap()
                .are_set
        );
        assert!(
            !rpc_server
                .are_bloom_indices_set(not_applied_set)
                .await
                .unwrap()
                .are_set
        );

        // Empty input -> empty output.
        assert!(rpc_server
            .batch_are_bloom_indices_set(vec![])
            .await
            .unwrap()
            .are_set
            .is_empty());

        // The batch endpoint preserves input order and duplicates.
        let inputs = vec![applied_set, not_applied_set, applied_set];
        let are_set = rpc_server
            .batch_are_bloom_indices_set(inputs.clone())
            .await
            .unwrap()
            .are_set;
        assert_eq!(vec![true, false, true], are_set);
        assert_eq!(inputs.len(), are_set.len());

        // The batch endpoint agrees with the single-set endpoint element-wise.
        for set in inputs {
            let single = rpc_server.are_bloom_indices_set(set).await.unwrap().are_set;
            let batched = rpc_server
                .batch_are_bloom_indices_set(vec![set])
                .await
                .unwrap()
                .are_set;
            assert_eq!(vec![single], batched);
        }
    }

    #[apply(shared_tokio_runtime)]
    async fn batch_are_bloom_indices_set_rejects_too_many_index_sets() {
        let rpc_server = test_rpc_server().await;
        let got = MAX_BATCH_ARE_BLOOM_INDICES_SET_INDEX_SETS + 1;
        let absolute_index_set = AbsoluteIndexSet::new([0_u128; NUM_TRIALS as usize]);

        let err = rpc_server
            .batch_are_bloom_indices_set(vec![absolute_index_set; got])
            .await
            .unwrap_err();

        assert_eq!(
            RpcError::TooManyAbsoluteIndexSets {
                max: MAX_BATCH_ARE_BLOOM_INDICES_SET_INDEX_SETS,
                got
            },
            err
        );
    }

    #[apply(shared_tokio_runtime)]
    async fn restore_membership_proof_rejects_too_many_index_sets() {
        let absolute_index_set = AbsoluteIndexSet::new([0_u128; NUM_TRIALS as usize]);
        let got = MAX_RESTORE_MEMBERSHIP_PROOF_INDEX_SETS + 1;

        for unrestricted in [false, true] {
            let mut rpc_server = test_rpc_server().await;
            rpc_server.unrestricted = unrestricted;

            let err = rpc_server
                .restore_membership_proof(vec![absolute_index_set; got])
                .await
                .unwrap_err();

            assert_eq!(
                RpcError::TooManyAbsoluteIndexSets {
                    max: MAX_RESTORE_MEMBERSHIP_PROOF_INDEX_SETS,
                    got
                },
                err
            );
        }
    }

    #[test_strategy::proptest(async = "tokio", cases = 5)]
    async fn tip_calls_are_consistent(
        #[strategy(txkernel::with_lengths(0, 2, 2, true))]
        tx_block1: neptune_consensus::transaction::transaction_kernel::TransactionKernel,
    ) {
        let mut rpc_server = test_rpc_server().await;

        let tx_block1 = Transaction {
            kernel: tx_block1,
            proof: TransactionProof::invalid(),
        };
        let block1 = invalid_block_with_transaction(&Block::genesis(Network::Main), tx_block1);
        rpc_server.state.set_new_tip(block1.clone()).await.unwrap();

        let digest = rpc_server.tip_digest().await.unwrap().digest;
        assert_eq!(block1.hash(), digest);

        let block = rpc_server.tip().await.unwrap().block;
        let proof = rpc_server.tip_proof().await.unwrap().proof;
        assert_eq!(block.proof, proof);

        let kernel = rpc_server.tip_kernel().await.unwrap().kernel;
        let header = rpc_server.tip_header().await.unwrap().header;
        assert_eq!(kernel.header, header);

        let body = rpc_server.tip_body().await.unwrap().body;
        let transaction_kernel = rpc_server.tip_transaction_kernel().await.unwrap().kernel;
        assert_eq!(body.transaction_kernel, transaction_kernel);

        let announcements = rpc_server.tip_announcements().await.unwrap().announcements;
        assert_eq!(transaction_kernel.announcements, announcements);
    }

    #[test_strategy::proptest(async = "tokio", cases = 5)]
    async fn get_block_calls_are_consistent(
        #[strategy(0usize..8)] _num_announcements: usize,
        #[strategy(txkernel::with_lengths(0, 2, #_num_announcements, true))]
        tx_block1: neptune_consensus::transaction::transaction_kernel::TransactionKernel,
    ) {
        let mut rpc_server = test_rpc_server().await;

        let tx_block1 = Transaction {
            kernel: tx_block1,
            proof: TransactionProof::invalid(),
        };
        let block1 = invalid_block_with_transaction(&Block::genesis(Network::Main), tx_block1);
        rpc_server.state.set_new_tip(block1.clone()).await.unwrap();

        for height in [BlockHeight::genesis(), BlockHeight::genesis().next()] {
            let height_selector = RpcBlockSelector::Height(height);
            let digest = rpc_server
                .get_block_digest(height_selector)
                .await
                .unwrap()
                .digest
                .expect("digest should be available");
            let selector = RpcBlockSelector::Digest(digest);

            let block = rpc_server
                .get_block(selector)
                .await
                .unwrap()
                .block
                .expect("block should exist");
            let proof = rpc_server
                .get_block_proof(selector)
                .await
                .unwrap()
                .proof
                .expect("proof should exist");
            assert_eq!(block.proof, proof);

            let kernel = rpc_server
                .get_block_kernel(selector)
                .await
                .unwrap()
                .kernel
                .expect("kernel should exist");
            let header = rpc_server
                .get_block_header(selector)
                .await
                .unwrap()
                .header
                .expect("header should exist");
            assert_eq!(kernel.header, header);
            assert_eq!(header.height, height);

            let body = rpc_server
                .get_block_body(selector)
                .await
                .unwrap()
                .body
                .expect("body should exist");
            let transaction_kernel = rpc_server
                .get_block_transaction_kernel(selector)
                .await
                .unwrap()
                .kernel
                .expect("transaction kernel should exist");
            assert_eq!(body.transaction_kernel, transaction_kernel);

            let announcements = rpc_server
                .get_block_announcements(selector)
                .await
                .unwrap()
                .announcements
                .expect("announcements should exist");
            assert_eq!(transaction_kernel.announcements, announcements);
        }
    }

    #[test_strategy::proptest(async = "tokio", cases = 5)]
    async fn get_block_digests_returns_competing_blocks(
        #[strategy(txkernel::with_lengths(0, 2, 2, true))]
        tx_block1: neptune_consensus::transaction::transaction_kernel::TransactionKernel,
        #[strategy(txkernel::with_lengths(0, 2, 2, true))]
        tx_block2: neptune_consensus::transaction::transaction_kernel::TransactionKernel,
    ) {
        let mut rpc_server = test_rpc_server().await;

        let tx_block1 = Transaction {
            kernel: tx_block1,
            proof: TransactionProof::invalid(),
        };
        let tx_block2 = Transaction {
            kernel: tx_block2,
            proof: TransactionProof::invalid(),
        };
        let block1 = invalid_block_with_transaction(&Block::genesis(Network::Main), tx_block1);
        let block2 = invalid_block_with_transaction(&Block::genesis(Network::Main), tx_block2);
        rpc_server.state.set_new_tip(block1.clone()).await.unwrap();
        rpc_server.state.set_new_tip(block2.clone()).await.unwrap();

        let digests = rpc_server
            .get_block_digests(BlockHeight::genesis().next().into())
            .await
            .unwrap()
            .digests;

        let expected: HashSet<_> = [block1.hash(), block2.hash()].into();
        let actual: HashSet<_> = digests.into_iter().collect();

        assert_eq!(expected, actual);
    }

    #[apply(shared_tokio_runtime)]
    async fn is_block_canonical_consistency() {
        let rpc_server = test_rpc_server().await;

        // Test genesis block is canonical
        let genesis_digest = rpc_server.tip_digest().await.unwrap().digest;
        let is_genesis_canonical = rpc_server
            .is_block_canonical(genesis_digest)
            .await
            .unwrap()
            .canonical;
        assert!(is_genesis_canonical, "Genesis block should be canonical");

        // Test non-existent block is not canonical
        let fake_digest = Digest::default();
        let is_fake_canonical = rpc_server
            .is_block_canonical(fake_digest)
            .await
            .unwrap()
            .canonical;
        assert!(
            !is_fake_canonical,
            "Non-existent block should not be canonical"
        );
    }

    #[test_strategy::proptest(async = "tokio", cases = 5)]
    async fn utxo_calls_are_consistent(
        #[strategy(0usize..8)] _num_outputs: usize,
        #[strategy(txkernel::with_lengths(0usize, #_num_outputs, 0usize, true))]
        transaction_kernel: neptune_consensus::transaction::transaction_kernel::TransactionKernel,
    ) {
        let mut rpc_server = test_rpc_server().await;

        // Before new block check size of aocl leaves so we can know exact index of new outputs
        let num_aocl_leaves = rpc_server
            .state
            .lock_guard()
            .await
            .chain
            .archival_state()
            .archival_mutator_set
            .ams()
            .aocl
            .num_leafs()
            .await;

        let transaction = Transaction {
            kernel: transaction_kernel,
            proof: TransactionProof::invalid(),
        };
        let block = invalid_block_with_transaction(&Block::genesis(Network::Main), transaction);
        rpc_server.state.set_new_tip(block.clone()).await.unwrap();

        for (i, output) in block.body().transaction_kernel().outputs.iter().enumerate() {
            let utxo_index = num_aocl_leaves + i as u64;
            let digest_entry = rpc_server
                .get_utxo_digest(utxo_index)
                .await
                .expect("failed to get utxo digest");

            let digest = digest_entry.digest.expect("missing digest for utxo output");

            assert_eq!(
                output.canonical_commitment, digest,
                "canonical commitment mismatch for utxo at index {utxo_index}"
            );

            // Check origin of UTXO
            let origin_response = rpc_server
                .find_utxo_origin((*output).into(), None)
                .await
                .expect("find_utxo_origin RPC failed");

            let origin_block = origin_response.block;
            assert!(
                origin_block.is_some(),
                "expected origin block for utxo {utxo_index}"
            );
            assert_eq!(
                origin_block.unwrap(),
                block.hash(),
                "origin block mismatch for utxo {utxo_index}"
            );
        }
    }

    #[traced_test]
    #[apply(shared_tokio_runtime)]
    async fn remote_wallets_behave_correctly() {
        let network = Network::Testnet(42);
        let rpc_cli = cli_args::Args::default_with_network(network);
        let mut rpc_server = test_rpc_server_with_cli_args_and_wallet(
            rpc_cli,
            WalletEntropy::new_pseudorandom([0u8; 32]),
        )
        .await;
        let mock_now = network.launch_date() + Timestamp::months(3);
        rpc_server = rpc_server.with_mock_time(mock_now);

        // Prepare a transaction to our wallet coming from devnet wallet.
        let mut cli = cli_args::Args::default_with_network(network);
        cli.tx_proving_capability = Some(TxProvingCapability::ProofCollection);
        let mut devnet_node =
            mock_genesis_global_state(0, WalletEntropy::devnet_wallet(), cli).await;

        let rpc_address = rpc_server
            .state
            .api()
            .wallet()
            .next_receiving_address(KeyType::Generation)
            .await
            .unwrap();
        let mock_amount = NativeCurrencyAmount::coins_from_str("1").unwrap();
        let accept_lustrations = true;
        let devnet_artifacts = devnet_node
            .api_mut()
            .tx_sender_mut()
            .send(
                vec![OutputFormat::AddressAndAmount(rpc_address, mock_amount)],
                Default::default(),
                mock_amount,
                mock_now,
                accept_lustrations,
            )
            .await
            .unwrap();

        // Pass transaction into rpc_server network.
        let block_1 = invalid_block_with_transaction(
            &Block::genesis(network),
            devnet_artifacts.transaction().clone(),
        );
        let block_2 = invalid_empty_block(&block_1, network);
        rpc_server.state.set_new_tip(block_1.clone()).await.unwrap();
        rpc_server.state.set_new_tip(block_2.clone()).await.unwrap();

        // Fetch block 1 and 2 and tip and ensure announcement in block 1
        // matches after de/serialization.
        let blocks = rpc_server
            .get_blocks(1u64.into(), 2u64.into())
            .await
            .unwrap()
            .blocks;
        assert_eq!(blocks.len(), 2);

        let announcement: Announcement = blocks[0].kernel.body.transaction_kernel.announcements[0]
            .clone()
            .into();
        let expected_announcement = devnet_artifacts.details().announcements()[0].clone();
        assert_eq!(announcement, expected_announcement);

        // Try restoring MSMP thru RPC and ensure it matches the one maintained by our wallet.
        let wallet_status = rpc_server
            .state
            .lock_guard()
            .await
            .get_wallet_status_for_tip()
            .await;

        let SyncedUtxo {
            aocl_leaf_index,
            utxo,
            sender_randomness,
            receiver_preimage,
            ..
        } = &wallet_status.synced_unspent(None).next().unwrap();
        let item = Tip5::hash(utxo);

        let absolute_index_set = AbsoluteIndexSet::compute(
            item,
            *sender_randomness,
            *receiver_preimage,
            *aocl_leaf_index,
        );
        let msmp_snapshot = rpc_server
            .restore_membership_proof(vec![absolute_index_set])
            .await
            .expect("restore to succeed")
            .snapshot;
        let extracted_msmp = msmp_snapshot.membership_proofs[0]
            .clone()
            .extract_ms_membership_proof(*aocl_leaf_index, *sender_randomness, *receiver_preimage)
            .unwrap();

        let msa = rpc_server
            .state
            .lock_guard()
            .await
            .chain
            .tip_mutator_set_after();
        assert!(msa.verify(item, &extracted_msmp));

        // Try submitting a valid transaction (ProofCollection) by RPC.
        let tx_creation_config = TxCreationConfig::default()
            .with_prover_capability(TxProvingCapability::ProofCollection);
        let artifacts = rpc_server
            .state
            .api()
            .tx_initiator_internal()
            .create_transaction(
                Default::default(),
                mock_amount,
                mock_now + Timestamp::minutes(1),
                tx_creation_config,
                ConsensusRuleSet::infer_from(network, block_2.header().height),
            )
            .await
            .unwrap();
        let rpc_transaction = artifacts.transaction().clone().try_into().unwrap();
        let submit_tx_response = rpc_server
            .submit_transaction(rpc_transaction)
            .await
            .expect("submission to succeed");

        assert!(submit_tx_response.success);
    }

    #[apply(shared_tokio_runtime)]
    async fn mining_scenarios_validated_properly() {
        use neptune_rpc_api::api::rpc::SubmitBlockError;

        let network = Network::Testnet(42);
        let rpc_cli = cli_args::Args::default_with_network(network);
        let mut rpc_server = test_rpc_server_with_cli_args_and_wallet(
            rpc_cli,
            WalletEntropy::new_pseudorandom([0u8; 32]),
        )
        .await;

        let genesis = Block::genesis(network);
        let block1 = fake_valid_deterministic_successor(&genesis, network).await;
        rpc_server
            .state
            .lock_mut(|x| {
                x.mining_state.block_proposal = BlockProposal::ForeignComposition(block1.clone())
            })
            .await;
        let guesser_address = rpc_server
            .state
            .lock_guard_mut()
            .await
            .wallet_state
            .next_unused_spending_key(KeyType::Generation)
            .await
            .to_address();

        let RpcBlockTemplate { block, metadata } = rpc_server
            .get_block_template(guesser_address.to_bech32m(network).unwrap())
            .await
            .unwrap()
            .template
            .unwrap();

        assert_eq!(
            rpc_server
                .submit_block(block.clone(), block.kernel.header.pow)
                .await
                .unwrap_err(),
            RpcError::SubmitBlock(SubmitBlockError::InsufficientWork)
        );

        let solution = metadata.solve(ConsensusRuleSet::HardforkGamma);
        assert!(
            rpc_server
                .submit_block(block.clone(), solution)
                .await
                .unwrap()
                .success,
            "Node must accept valid new tip."
        );

        // Stripping the proof also invalidates the solution, since the block's
        // proof is committed to by its hash. So the proof-of-work check, which
        // runs first, is the one that rejects this.
        let mut bad_proposal = block;
        bad_proposal.proof = None;
        assert_eq!(
            rpc_server
                .submit_block(bad_proposal.clone(), solution)
                .await
                .unwrap_err(),
            RpcError::SubmitBlock(SubmitBlockError::InsufficientWork)
        );
    }

    #[test_strategy::proptest(async = "tokio", cases = 5)]
    async fn mempool_calls_are_consistent(
        #[strategy(0usize..10)] tx_count: usize,
        #[strategy(0usize..=#tx_count)] sp_count: usize,
    ) {
        let mut rpc_server = test_rpc_server().await;

        // Create some witness txs to be added into mempool.
        let mut txs = make_plenty_mock_transaction_supported_by_primitive_witness(tx_count);
        // Make some of txs SP-backed so we can test proof extraction.
        for txi in txs.iter_mut().take(sp_count) {
            txi.proof = TransactionProof::invalid();
        }

        // Insert transactions to mempool.
        for tx in &txs {
            rpc_server
                .state
                .lock_guard_mut()
                .await
                .mempool_insert(tx.clone(), UpgradePriority::Irrelevant)
                .await;
        }

        // Test mempool size matches what we are expecting.
        let mempool_txs = rpc_server.transactions().await.unwrap().transactions;
        assert_eq!(mempool_txs.len(), tx_count);

        for tx in txs {
            let id = tx.txid();

            // Test transaction kernel can be extracted and contents match.
            let kernel = rpc_server
                .get_transaction_kernel(id.into())
                .await
                .unwrap()
                .kernel;
            assert!(kernel.is_some());
            assert_eq!(tx.kernel, kernel.unwrap().into());

            // Test transaction proofs can be extracted and contents match.
            let proof = rpc_server
                .get_transaction_proof(id.into())
                .await
                .unwrap()
                .proof;
            match tx.proof {
                // Witness-backed transactions proofs cannot be exposed as it exposes private data.
                TransactionProof::Witness(_) => assert!(proof.is_none()),
                _ => {
                    assert!(proof.is_some());
                    assert_eq!(proof.unwrap(), tx.proof.try_into().unwrap());
                }
            }
        }
    }

    #[apply(shared_tokio_runtime)]
    async fn supply_methods_return_reasonable_results() {
        let rpc_server = test_rpc_server().await;
        let circulating_supply = rpc_server.circulating_supply().await.unwrap();
        let max_supply = rpc_server.max_supply().await.unwrap();
        let burned_supply = rpc_server.burned_supply().await.unwrap();

        let premine = PREMINE_MAX_SIZE;
        let claims_pool = INITIAL_BLOCK_SUBSIDY
            .scalar_mul(u32::try_from(NUM_BLOCKS_SKIPPED_BECAUSE_REBOOT).unwrap());
        assert_eq!(premine + claims_pool, circulating_supply.amount.into());

        // equal up to tiny error
        assert!(NativeCurrencyAmount::coins(42_000_000) >= max_supply.amount.into());

        assert_eq!(NativeCurrencyAmount::zero(), burned_supply.amount.into());
    }

    #[apply(shared_tokio_runtime)]
    async fn block_heights_by_flag_empty() {
        let cli_args = cli_args::Args {
            utxo_index: true,
            network: Network::Main,
            ..Default::default()
        };
        let rpc_server = test_rpc_server_with_cli_args(cli_args).await;
        assert!(
            rpc_server
                .block_heights_by_flags_call(BlockHeightsByFlagsRequest {
                    announcement_flags: vec![],
                })
                .await
                .unwrap()
                .block_heights
                .is_empty(),
            "Response to empty request must be empty when no blocks are indexed"
        );

        let an_announcement_flag = AnnouncementFlag {
            flag: bfe!(0),
            receiver_id: bfe!(0),
        };
        assert!(
            rpc_server
                .block_heights_by_flags_call(BlockHeightsByFlagsRequest {
                    announcement_flags: vec![an_announcement_flag],
                })
                .await
                .unwrap()
                .block_heights
                .is_empty(),
            "Response to non-empty request must be empty when no blocks are indexed"
        );
    }

    #[apply(shared_tokio_runtime)]
    async fn block_heights_by_flag_with_match() {
        let cli_args = cli_args::Args {
            utxo_index: true,
            network: Network::Main,
            ..Default::default()
        };
        let mut rpc_server = test_rpc_server_with_cli_args(cli_args).await;
        let network = rpc_server.state.cli().network;
        let genesis = Block::genesis(network);
        let some_announcements = vec![
            Announcement::new(bfe_vec![4, 6, 7, 2]),
            Announcement::new(bfe_vec![4446, 4447, 7, 2]),
            Announcement::new(bfe_vec![1, 6, 7, 2]),
        ];
        let block1 = invalid_empty_block_with_announcements(&genesis, network, some_announcements);

        let with_match = vec![AnnouncementFlag {
            flag: bfe!(4446),
            receiver_id: bfe!(4447),
        }];
        assert!(rpc_server
            .block_heights_by_flags(with_match.clone())
            .await
            .unwrap()
            .block_heights
            .is_empty());

        rpc_server.state.set_new_tip(block1.clone()).await.unwrap();

        assert_eq!(
            vec![BlockHeight::from(1u64)],
            rpc_server
                .block_heights_by_flags(with_match)
                .await
                .unwrap()
                .block_heights
        );

        let no_match = vec![AnnouncementFlag {
            flag: bfe!(4446),
            receiver_id: bfe!(1_001),
        }];
        assert!(rpc_server
            .block_heights_by_flags(no_match)
            .await
            .unwrap()
            .block_heights
            .is_empty());
    }

    fn random_multiaddr() -> Multiaddr {
        let mut test_runner =
            proptest::test_runner::TestRunner::new(proptest::test_runner::Config::default());
        proptest::strategy::ValueTree::current(
            &proptest::prelude::Strategy::new_tree(&arb_multiaddr(), &mut test_runner).unwrap(),
        )
    }

    #[apply(shared_tokio_runtime)]
    async fn network_commands_do_not_crash() {
        // Network commands have an *indirect* effect on state. The main loop
        // receives messages from the RPC server and may modify state directly
        // or may pass on messages to the network actor or to the peer loop
        // which then modify state. These secondary effects are not in the
        // scope of this test module. For now it suffices to verify that the
        // network commands can be delivered without crashing.
        let mut rpc_server = test_rpc_server().await;
        rpc_server.unrestricted = true;

        let multiaddr = random_multiaddr();

        rpc_server.ban(multiaddr.clone()).await.unwrap();
        rpc_server.unban(multiaddr.clone()).await.unwrap();
        rpc_server.unban_all().await.unwrap();
        rpc_server.dial(multiaddr).await.unwrap();
        rpc_server.probe_nat().await.unwrap();
        rpc_server.reset_relay_reservations().await.unwrap();
        rpc_server.get_network_overview().await
            .expect_err("dummy main loop consumes and drops incoming messages including oneshot back-communication channel");
    }

    #[apply(shared_tokio_runtime)]
    async fn network_commands_require_unrestricted_access() {
        let rpc_server = test_rpc_server().await;

        let multiaddr = random_multiaddr();

        let err = RpcError::RestrictedAccess;
        assert_eq!(err, rpc_server.ban(multiaddr.clone()).await.unwrap_err());
        assert_eq!(err, rpc_server.unban(multiaddr.clone()).await.unwrap_err());
        assert_eq!(err, rpc_server.unban_all().await.unwrap_err());
        assert_eq!(err, rpc_server.dial(multiaddr).await.unwrap_err());
        assert_eq!(err, rpc_server.probe_nat().await.unwrap_err());
        assert_eq!(
            err,
            rpc_server.reset_relay_reservations().await.unwrap_err()
        );
        assert_eq!(err, rpc_server.get_network_overview().await.unwrap_err());
    }

    /// Setting the coinbase transaction needs unrestricted access, a
    /// well-formed primitive witness that validates, and consensus rules that
    /// allow coinbase inputs in the next block. With all of these, the
    /// transaction reaches the mining state, and no transaction unsets it.
    #[apply(shared_tokio_runtime)]
    async fn set_coinbase_tx_reaches_the_mining_state() {
        use neptune_consensus::transaction::primitive_witness::PrimitiveWitness;
        use neptune_consensus::transaction::transaction_kernel::TransactionKernelModifier;
        use neptune_rpc_api::model::mining::RpcPrimitiveWitness;
        use proptest::strategy::Strategy;
        use proptest::strategy::ValueTree;

        let witness = PrimitiveWitness::arbitrary_with_size_numbers(Some(1), 2, 2)
            .new_tree(&mut proptest::test_runner::TestRunner::deterministic())
            .unwrap()
            .current();
        let rpc_witness = RpcPrimitiveWitness::from(&witness);

        let mut rpc_server =
            test_rpc_server_with_cli_args(cli_args::Args::default_with_network(Network::RegTest))
                .await;
        assert_eq!(
            RpcError::RestrictedAccess,
            rpc_server
                .set_coinbase_tx(Some(rpc_witness.clone()))
                .await
                .unwrap_err()
        );

        rpc_server.unrestricted = true;
        let malformed: RpcPrimitiveWitness =
            serde_json::from_str("\"0x0000000000000001\"").unwrap();
        assert!(matches!(
            rpc_server.set_coinbase_tx(Some(malformed)).await,
            Err(RpcError::MalformedPrimitiveWitness(_))
        ));

        // A fee that the inputs, outputs and coinbase do not balance fails the
        // native currency's type script.
        let mut invalid = witness.clone();
        invalid.kernel = TransactionKernelModifier::default()
            .fee(invalid.kernel.fee + NativeCurrencyAmount::coins(1))
            .modify(invalid.kernel);
        assert!(matches!(
            rpc_server
                .set_coinbase_tx(Some(RpcPrimitiveWitness::from(&invalid)))
                .await,
            Err(RpcError::InvalidCoinbaseTx(_))
        ));

        rpc_server
            .set_coinbase_tx(Some(rpc_witness.clone()))
            .await
            .unwrap();
        let mining_state_tx = || async {
            rpc_server
                .state
                .lock_guard()
                .await
                .mining_state
                .coinbase_tx()
        };
        assert_eq!(Some(witness), mining_state_tx().await);

        rpc_server.set_coinbase_tx(None).await.unwrap();
        assert_eq!(None, mining_state_tx().await);

        let mut main_rpc_server = test_rpc_server().await;
        main_rpc_server.unrestricted = true;
        assert_eq!(
            RpcError::CoinbaseInputsNotAllowed,
            main_rpc_server
                .set_coinbase_tx(Some(rpc_witness))
                .await
                .unwrap_err()
        );
    }

    #[apply(shared_tokio_runtime)]
    async fn validate_coin_amount() {
        let rpc_server = test_rpc_server().await;

        let good_string = "823457.983247";
        let good_decoded = NativeCurrencyAmount::coins_from_str(good_string).unwrap();
        assert_eq!(
            good_decoded,
            rpc_server
                .validate_coins_amount(good_string.to_string())
                .await
                .unwrap()
                .amount
                .unwrap()
                .into()
        );

        let negative_amt = "-1";
        assert!(rpc_server
            .validate_coins_amount(negative_amt.to_string())
            .await
            .unwrap()
            .amount
            .is_none());

        let not_an_amount = "béarnaise";
        assert!(rpc_server
            .validate_coins_amount(not_an_amount.to_string())
            .await
            .unwrap()
            .amount
            .is_none());
    }

    #[apply(shared_tokio_runtime)]
    async fn validate_nau_amount() {
        let rpc_server = test_rpc_server().await;

        let good_amt = 823457;
        let good_decoded = NativeCurrencyAmount::from_nau(good_amt);
        assert_eq!(
            good_decoded,
            rpc_server
                .validate_nau_amount(good_amt.to_string())
                .await
                .unwrap()
                .amount
                .unwrap()
                .into()
        );

        // Verify "0" is valid amount
        assert!(rpc_server
            .validate_nau_amount("0".to_string())
            .await
            .unwrap()
            .amount
            .unwrap()
            .0
            .is_zero());

        let max = NativeCurrencyAmount::MAX_NAU;
        let max_decoded = NativeCurrencyAmount::from_nau(max);
        assert_eq!(
            max_decoded,
            rpc_server
                .validate_nau_amount(max.to_string())
                .await
                .unwrap()
                .amount
                .unwrap()
                .0
        );

        let negative_amt = -1;
        assert!(rpc_server
            .validate_nau_amount(negative_amt.to_string())
            .await
            .unwrap()
            .amount
            .is_none());

        let not_an_amount = "béarnaise";
        assert!(rpc_server
            .validate_nau_amount(not_an_amount.to_string())
            .await
            .unwrap()
            .amount
            .is_none());

        let too_big = NativeCurrencyAmount::MAX_NAU + 1;
        assert!(rpc_server
            .validate_nau_amount(too_big.to_string())
            .await
            .unwrap()
            .amount
            .is_none());
    }

    #[apply(shared_tokio_runtime)]
    async fn unspent_utxos_call_premine_recipient() {
        let network = Network::Main;
        let cli = cli_args::Args::default_with_network(network);
        let rpc_server =
            test_rpc_server_with_cli_args_and_wallet(cli, WalletEntropy::devnet_wallet()).await;
        let unspent_utxos = rpc_server.unspent_utxos().await.unwrap().utxos;
        assert_eq!(1, unspent_utxos.len());
        assert_eq!(1, unspent_utxos[0].num_confirmations.unwrap());
        assert_eq!(
            NativeCurrencyAmount::coins(20),
            unspent_utxos[0].amount.into()
        );
    }

    #[apply(shared_tokio_runtime)]
    async fn derivation_index_at_startup() {
        let network = Network::Main;
        let cli = cli_args::Args::default_with_network(network);
        let wallet = WalletEntropy::devnet_wallet();
        let rpc_server = test_rpc_server_with_cli_args_and_wallet(cli, wallet.clone()).await;
        for key_type in KeyType::iter() {
            assert_eq!(
                0,
                rpc_server
                    .derivation_index(key_type)
                    .await
                    .unwrap()
                    .derivation_index
            );
        }
    }

    mod send {
        use neptune_consensus::transaction::utxo_triple::UtxoTriple;
        use neptune_wallet::address::generation_address::GenerationReceivingAddress;

        use super::*;

        #[traced_test]
        #[apply(shared_tokio_runtime)]
        async fn send_from_premine_receiver() {
            let network = Network::Testnet(42);
            let cli = cli_args::Args {
                network,
                rpc_modules: vec![Namespace::Personal, Namespace::Mempool],
                unsafe_rpc: true,
                tx_proving_capability: Some(TxProvingCapability::ProofCollection),
                ..Default::default()
            };
            let wallet_entropy = WalletEntropy::devnet_wallet();
            let rpc_server =
                test_rpc_server_with_cli_args_and_wallet(cli, wallet_entropy.clone()).await;
            let send_amt = NativeCurrencyAmount::coins(2);
            let fee = NativeCurrencyAmount::coins(2);
            let recipient = GenerationReceivingAddress::derive_from_seed(Digest::default());
            let accept_lustrations = false;

            let resp = rpc_server
                .send(
                    send_amt.into(),
                    fee.into(),
                    recipient.to_bech32m(network).unwrap(),
                    None,
                    None,
                    Some("on-chain".to_string()),
                    Some("on-chain".to_string()),
                    None,
                    accept_lustrations,
                )
                .await
                .unwrap();

            let receiver_digest = recipient.receiver_postimage();
            let expected_sender_randomness =
                wallet_entropy.generate_sender_randomness(BlockHeight::genesis(), receiver_digest);

            // One of the outputs must match the initiated transaction.
            let triple = UtxoTriple {
                utxo: Utxo::new_native_currency(recipient.lock_script().hash(), send_amt),
                sender_randomness: expected_sender_randomness,
                receiver_digest,
            };
            assert!(resp.outputs.contains(&triple.addition_record().into()));

            // Do not check if tx is in mempool since no main loop / real node
            // is running in this test.
        }
    }

    mod history {
        use neptune_database::storage::storage_vec::traits::StorageVecBase;
        use neptune_wallet::address::ReceivingAddress;

        use super::*;

        #[apply(shared_tokio_runtime)]
        async fn incoming_history_no_filter() {
            let network = Network::Testnet(42);
            let num_transactions = 25;
            let amt_per_tx = NativeCurrencyAmount::from_nau(17);
            let fee_per_tx = NativeCurrencyAmount::from_nau(2);
            let (rpc_server, _) =
                state_with_transaction_history(network, num_transactions, amt_per_tx, fee_per_tx)
                    .await;

            let num_mutxos = rpc_server
                .state
                .lock_guard()
                .await
                .wallet_state
                .wallet_db
                .monitored_utxos()
                .len()
                .await;

            let all_incoming = rpc_server
                .incoming_history(
                    false, None, None, None, None, None, None, None, None, None, None,
                )
                .await
                .unwrap()
                .outputs;

            assert_eq!(num_mutxos, all_incoming.len() as u64);

            for incoming in all_incoming {
                assert!(incoming.canonical);

                // Verify that index into block outputs is correct.
                let receiving_block = rpc_server
                    .state
                    .lock_guard()
                    .await
                    .chain
                    .archival_state()
                    .get_block(incoming.confirmed_block)
                    .await
                    .unwrap()
                    .unwrap();

                assert_eq!(
                    receiving_block.all_addition_records().unwrap()
                        [incoming.output_index.unwrap() as usize],
                    incoming.addition_record.into()
                );

                assert!(rpc_server
                    .state
                    .lock_guard()
                    .await
                    .wallet_state
                    .can_unlock(&incoming.utxo.into()));
            }
        }

        #[apply(shared_tokio_runtime)]
        async fn incoming_history_filter_lock_script_hash() {
            let network = Network::Testnet(42);
            let num_transactions = 19;
            let amt_per_tx = NativeCurrencyAmount::from_nau(18);
            let fee_per_tx = NativeCurrencyAmount::from_nau(23);
            let (rpc_server, receiver) =
                state_with_transaction_history(network, num_transactions, amt_per_tx, fee_per_tx)
                    .await;

            let lock_script_hash = receiver.lock_script_hash();
            let incoming_to_address = rpc_server
                .incoming_history(
                    false,
                    None,
                    None,
                    None,
                    None,
                    Some(lock_script_hash),
                    None,
                    None,
                    None,
                    None,
                    None,
                )
                .await
                .unwrap()
                .outputs;

            for (i, incoming) in incoming_to_address.into_iter().enumerate() {
                assert!(incoming.canonical);

                let expected_block_height: BlockHeight = ((i + 1) as u64).into();
                assert_eq!(expected_block_height, incoming.confirmed_height);

                // Verify that index into block outputs is correct.
                let receiving_block = rpc_server
                    .state
                    .lock_guard()
                    .await
                    .chain
                    .archival_state()
                    .get_block(incoming.confirmed_block)
                    .await
                    .unwrap()
                    .unwrap();

                assert_eq!(
                    receiving_block.all_addition_records().unwrap()
                        [incoming.output_index.unwrap() as usize],
                    incoming.addition_record.into()
                );

                let utxo: Utxo = incoming.utxo.into();
                assert!(rpc_server
                    .state
                    .lock_guard()
                    .await
                    .wallet_state
                    .can_unlock(&utxo));

                assert_eq!(
                    receiver.to_bech32m(network).unwrap(),
                    incoming.receiving_address.unwrap()
                );
                assert_eq!(receiver.privacy_digest(), incoming.receiver_preimage.hash());
                assert_eq!(amt_per_tx, utxo.get_native_currency_amount());
            }
        }

        #[apply(shared_tokio_runtime)]
        async fn incoming_history_pagination() {
            let network = Network::Testnet(42);

            // total num monitored UTXOS: {num_transactions} * 2 + 1 = 17
            let num_transactions = 8;
            let amt_per_tx = NativeCurrencyAmount::from_nau(17);
            let fee_per_tx = NativeCurrencyAmount::from_nau(2);
            let (rpc_server, _) =
                state_with_transaction_history(network, num_transactions, amt_per_tx, fee_per_tx)
                    .await;

            let page = async |page| {
                rpc_server
                    .incoming_history(
                        false,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        Some(8),
                        Some(page),
                    )
                    .await
                    .unwrap()
                    .outputs
            };

            let page0 = page(0).await;
            let page1 = page(1).await;
            let page2 = page(2).await;

            assert_eq!(8, page0.len());
            assert_eq!(8, page1.len());
            assert_eq!(1, page2.len());

            assert_ne!(page0, page1);
        }

        #[apply(shared_tokio_runtime)]
        async fn outgoing_history_is_consistent() {
            // Verify that transaction filtering works.

            let network = Network::Testnet(42);
            let num_transactions = 20;
            let amt_per_tx = NativeCurrencyAmount::one_nau();
            let fee_per_tx = NativeCurrencyAmount::one_nau();
            let (rpc_server, to_address) =
                state_with_transaction_history(network, num_transactions, amt_per_tx, fee_per_tx)
                    .await;
            let receiver_digest_with_matches = to_address.privacy_digest();
            let many_matches = rpc_server
                .outgoing_history(
                    None,
                    Some(receiver_digest_with_matches),
                    None,
                    None,
                    None,
                    None,
                    None,
                )
                .await
                .unwrap()
                .matching_sent;
            assert_eq!(num_transactions, many_matches.len());

            let capped_matches_page0 = rpc_server
                .outgoing_history(
                    None,
                    Some(receiver_digest_with_matches),
                    None,
                    None,
                    None,
                    Some(7),
                    Some(0),
                )
                .await
                .unwrap()
                .matching_sent;
            assert_eq!(7, capped_matches_page0.len());

            let capped_matches_page1 = rpc_server
                .outgoing_history(
                    None,
                    Some(receiver_digest_with_matches),
                    None,
                    None,
                    None,
                    Some(7),
                    Some(1),
                )
                .await
                .unwrap()
                .matching_sent;
            assert_eq!(7, capped_matches_page1.len());
            assert_ne!(capped_matches_page0, capped_matches_page1);

            let capped_matches_page2 = rpc_server
                .outgoing_history(
                    None,
                    Some(receiver_digest_with_matches),
                    None,
                    None,
                    None,
                    Some(7),
                    Some(2),
                )
                .await
                .unwrap()
                .matching_sent;
            assert_eq!(
                6,
                capped_matches_page2.len(),
                "Page 2 must not be capped in length by request"
            );

            let state = rpc_server.state.lock_guard().await;
            let ams = state.chain.archival_state().archival_mutator_set.ams();
            let to_address = to_address.to_bech32m(network).unwrap();
            for sent_tx in capped_matches_page0
                .into_iter()
                .chain(capped_matches_page1)
                .chain(capped_matches_page2)
            {
                for input in &sent_tx.inputs {
                    assert!(
                        ams.absolute_index_set_was_applied(input.absolute_index_set.unwrap())
                            .await
                    );
                    assert!(input.aocl_leaf_index < 1000);
                }

                for output in &sent_tx.outputs {
                    assert!(output.owned);
                    let utxo: Utxo = output.utxo.clone().into();
                    assert!(!utxo.is_timelocked());

                    if !output.is_change {
                        assert_eq!(receiver_digest_with_matches, output.receiver_digest);
                        assert_eq!(to_address, output.to_address.to_owned().unwrap());
                        assert_eq!(amt_per_tx, utxo.get_native_currency_amount());
                    }
                }

                assert_eq!(fee_per_tx, sent_tx.fee.0);
            }

            let receiver_digest_no_matches = Digest::default();
            assert!(
                rpc_server
                    .outgoing_history(
                        None,
                        Some(receiver_digest_no_matches),
                        None,
                        None,
                        None,
                        None,
                        None,
                    )
                    .await
                    .unwrap()
                    .matching_sent
                    .is_empty(),
                "Must return empty list when receiver digest has no matches"
            )
        }

        /// Return an RPC server with state with wallet history. Also returns
        /// the address receiving all non-change transactions.
        async fn state_with_transaction_history(
            network: Network,
            num_blocks: usize,
            send_amount: NativeCurrencyAmount,
            fee_per_tx: NativeCurrencyAmount,
        ) -> (RpcServer, ReceivingAddress) {
            let cli_args = cli_args::Args {
                network,
                rpc_modules: vec![Namespace::Personal],
                unsafe_rpc: true,
                tx_proving_capability: Some(TxProvingCapability::ProofCollection),
                ..Default::default()
            };
            let mut rpc_server =
                test_rpc_server_with_cli_args_and_wallet(cli_args, WalletEntropy::devnet_wallet())
                    .await;

            let to_address = rpc_server
                .state
                .api()
                .wallet()
                .next_receiving_address(KeyType::Generation)
                .await
                .unwrap();

            // Create a lot of transactions in as many blocks.
            let mut previous_block = Block::genesis(network);
            let accept_lustrations = true;
            for _ in 1..=num_blocks {
                let devnet_artifacts = rpc_server
                    .state
                    .api_mut()
                    .tx_sender_mut()
                    .send(
                        vec![OutputFormat::AddressAndAmount(
                            to_address.clone(),
                            send_amount,
                        )],
                        Default::default(),
                        fee_per_tx,
                        previous_block.header().timestamp + Timestamp::months(7),
                        accept_lustrations,
                    )
                    .await
                    .unwrap();
                let block = invalid_block_with_transaction(
                    &previous_block,
                    devnet_artifacts.transaction().clone(),
                );
                rpc_server.state.set_new_tip(block.clone()).await.unwrap();

                previous_block = block;
            }

            (rpc_server, to_address)
        }
    }
}
