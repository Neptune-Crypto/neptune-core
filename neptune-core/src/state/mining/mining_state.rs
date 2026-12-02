use std::collections::HashMap;
use std::ops::Deref;

use itertools::Itertools;
use neptune_consensus::block::block_transaction::BlockTransaction;
use neptune_consensus::block::ComposerProofs;
use neptune_consensus::transaction::primitive_witness::PrimitiveWitness;
use neptune_consensus::transaction::primitive_witness::WitnessValidationError;
use neptune_primitives::mast_hash::MastHash;
use neptune_wallet::coinbase_distribution::CoinbaseDistribution;
use neptune_wallet::expected_utxo::ExpectedUtxo;
use tasm_lib::prelude::Digest;
use tokio::sync::watch;
use tracing::info;

use super::mining_status::MiningStatus;
use crate::state::BlockProposal;
use crate::Block;

/// Cap to prevent cached block proposals from eating up all RAM. Should never
/// be reached unless node is under some form of attack.
pub const MAX_NUM_EXPORTED_BLOCK_PROPOSAL_STORED: usize = 10_000;

/// The primitive witness of a coinbase transaction that an RPC caller set,
/// which validates.
///
/// Whether a witness validates depends on the witness alone, not on the tip,
/// so it is checked once, here, when the transaction is set, rather than in
/// every composition that considers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ValidCoinbaseTx(PrimitiveWitness);

impl ValidCoinbaseTx {
    pub(crate) async fn try_new(witness: PrimitiveWitness) -> Result<Self, WitnessValidationError> {
        witness.validate().await?;
        Ok(Self(witness))
    }
}

impl Deref for ValidCoinbaseTx {
    type Target = PrimitiveWitness;

    fn deref(&self) -> &PrimitiveWitness {
        &self.0
    }
}

#[derive(Debug, Default)]
struct OverrideCoinbaseSettings {
    coinbase_distribution: Option<CoinbaseDistribution>,

    /// A coinbase transaction an RPC caller set, which block proposals use in
    /// place of the one this node builds. A channel, so that the composer can
    /// wait for the caller to set it.
    coinbase_tx: watch::Sender<Option<ValidCoinbaseTx>>,
}

/// What the composer built for its latest proposal, for the next proposal
/// on the same predecessor to build on.
#[derive(Debug, Clone)]
pub(crate) struct ComposerWork {
    pub(crate) predecessor: Digest,
    pub(crate) block_transaction: BlockTransaction,
    pub(crate) composer_utxos: Vec<ExpectedUtxo>,
    pub(crate) proofs: ComposerProofs,

    /// The kernel MAST hash of the coinbase transaction an RPC caller set, if
    /// the block transaction was built with one, and None if it was built
    /// with the node's own.
    pub(crate) caller_coinbase_tx: Option<Digest>,
}

/// State related to the mining (composing and guessing) of the next block.
#[derive(Debug, Default)]
pub struct MiningState {
    /// The most profitable block proposal seen on the network. But not
    /// necessarily the one a guesser is guessing on as the proposal is only
    /// changed when the delta in reward meets a threshold. Only updateable by
    /// main loop.
    pub block_proposal: BlockProposal,

    /// The block proposals that were exported to external guessers. Not
    /// persisted. Only contains block proposals pertaining to the next block
    /// height. All exported proposals are forgotten when a new block is
    /// received.
    pub(crate) exported_block_proposals: HashMap<Digest, Block>,

    /// Indicates whether the guessing or composing task is running, and if so,
    /// since when.
    // Only the mining task should write to this, anyone can read.
    pub(crate) mining_status: MiningStatus,

    /// Cached data to make the next block proposal faster. Only the composer
    /// task writes to this.
    pub(crate) composer_work: Option<ComposerWork>,

    /// Parameters used to override default coinbase behavior. Can e.g. be used
    /// to set a new coinbase distribution for the next block proposal produced
    /// on this node.
    override_coinbase_settings: OverrideCoinbaseSettings,
}

impl MiningState {
    pub(crate) fn overridden_coinbase_distribution(&self) -> Option<CoinbaseDistribution> {
        self.override_coinbase_settings
            .coinbase_distribution
            .as_ref()
            .map(|x| x.to_owned())
    }

    pub fn set_coinbase_distribution(&mut self, coinbase_distribution: CoinbaseDistribution) {
        info!(
            "Changing coinbase distribution to length of {}. Distribution:\n{}",
            coinbase_distribution.len(),
            coinbase_distribution
                .iter()
                .map(|x| {
                    let liq_or_tl = if x.timelocked { "timelocked" } else { "liquid" };
                    let fraction = x.fraction_in_promille;
                    format!("{fraction} / 1000, {liq_or_tl}; ")
                })
                .join("\n")
        );
        self.override_coinbase_settings.coinbase_distribution = Some(coinbase_distribution);
    }

    pub(crate) fn unset_coinbase_distribution(&mut self) {
        self.override_coinbase_settings.coinbase_distribution = None;
    }

    pub(crate) fn coinbase_tx(&self) -> Option<PrimitiveWitness> {
        self.override_coinbase_settings
            .coinbase_tx
            .borrow()
            .as_deref()
            .cloned()
    }

    /// The coinbase transaction an RPC caller set, as it changes.
    pub(crate) fn watch_coinbase_tx(&self) -> watch::Receiver<Option<ValidCoinbaseTx>> {
        self.override_coinbase_settings.coinbase_tx.subscribe()
    }

    /// Unset the coinbase transaction an RPC caller set if and only if its
    /// kernel has MAST hash `kernel_mast_hash`, so that a caller who has set
    /// another one in the meantime keeps it.
    pub(crate) fn unset_coinbase_tx_if(&mut self, kernel_mast_hash: Digest) {
        self.override_coinbase_settings
            .coinbase_tx
            .send_if_modified(|coinbase_tx| {
                let unset = coinbase_tx
                    .as_ref()
                    .is_some_and(|tx| tx.kernel.mast_hash() == kernel_mast_hash);
                if unset {
                    info!(
                        "Unsetting coinbase transaction set by RPC caller, which no longer fits."
                    );
                    *coinbase_tx = None;
                }
                unset
            });
    }

    /// Have this node's block proposals use `coinbase_tx` in place of the
    /// coinbase transaction this node builds. `None` unsets it.
    pub(crate) fn set_coinbase_tx(&mut self, coinbase_tx: Option<ValidCoinbaseTx>) {
        info!(
            "{} coinbase transaction set by RPC caller.",
            if coinbase_tx.is_some() {
                "Setting"
            } else {
                "Unsetting"
            }
        );
        self.override_coinbase_settings
            .coinbase_tx
            .send_replace(coinbase_tx);
    }
}
