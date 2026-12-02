pub(crate) mod guesser_configuration;
pub mod mock_block_generator;
use std::cmp::max;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use anyhow::bail;
use anyhow::Result;
use block_header::BlockHeader;
use futures::channel::oneshot;
use neptune_consensus::block::block_header::BlockGuesser;
use neptune_consensus::block::block_header::BlockPow;
use neptune_consensus::block::block_transaction::BlockOrRegularTransaction;
use neptune_consensus::block::block_transaction::BlockTransaction;
use neptune_consensus::block::*;
use neptune_consensus::consensus_rule_set::ConsensusRuleSet;
use neptune_consensus::proof_abstractions::error::CreateProofError;
use neptune_consensus::proof_abstractions::tasm::program::TritonVmProofJobOptions;
use neptune_consensus::proof_abstractions::triton_vm_job_queue::vm_job_queue;
use neptune_consensus::proof_abstractions::triton_vm_job_queue::TritonVmJobPriority;
use neptune_consensus::proof_abstractions::triton_vm_job_queue::TritonVmJobQueue;
use neptune_consensus::transaction::primitive_witness::PrimitiveWitness;
use neptune_consensus::transaction::transaction_proof::TransactionProofType;
use neptune_consensus::transaction::validity::single_proof::single_proof_claims_agree;
use neptune_consensus::transaction::*;
use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;
use neptune_job_queue::errors::JobHandleError;
use neptune_mempool::transaction_kernel_id::Txid;
use neptune_mempool::tx_upgrade_filter::TxUpgradeFilter;
use neptune_mempool::upgrade_priority::UpgradePriority;
use neptune_primitives::block_height::BlockHeight;
use neptune_primitives::difficulty_control::difficulty_control;
use neptune_primitives::mast_hash::MastHash;
use neptune_primitives::network::Network;
use neptune_primitives::timestamp::Timestamp;
use neptune_wallet::composer_parameters::prepare_coinbase_transaction_stateless;
use neptune_wallet::composer_parameters::ComposerParameters;
use neptune_wallet::expected_utxo::ExpectedUtxo;
use neptune_wallet::transaction_details::TransactionDetails;
use neptune_wallet::transaction_output::TxOutputList;
use num_traits::Zero;
use rand::rngs::StdRng;
use rand::RngExt;
use rand::SeedableRng;
use rayon::iter::ParallelIterator;
use rayon::ThreadPoolBuilder;
use tasm_lib::triton_vm::prelude::BFieldElement;
use tasm_lib::twenty_first::tip5::digest::Digest;
use tokio::select;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time;
use tokio::time::sleep;
use tracing::*;

use crate::api::tx_initiation::builder::transaction_builder::TransactionBuilder;
use crate::api::tx_initiation::builder::transaction_proof_builder::TransactionProofBuilder;
use crate::api::tx_initiation::builder::triton_vm_proof_job_options_builder::TritonVmProofJobOptionsBuilder;
use crate::application::loops::channel::*;
use crate::application::loops::main_loop::proof_upgrader::FixJob;
use crate::application::loops::main_loop::proof_upgrader::UpgradeJob;
use crate::application::loops::mine_loop::guesser_configuration::GuessingConfiguration;
use crate::application::loops::mine_loop::mock_block_generator::MockBlockGenerator;
use crate::state::mining::mining_state::ComposerWork;
use crate::state::GlobalStateLock;
use crate::COMPOSITION_FAILED_EXIT_CODE;

/// Creates a block transaction and composes a block from it. Returns the block
/// and the composer UTXOs. Block will reward caller according to block
/// proposal parameters.
pub(crate) async fn compose_block_helper(
    latest_block: Block,
    mut global_state_lock: GlobalStateLock,
    coinbase_timestamp: Timestamp,
    job_options: TritonVmProofJobOptions,
) -> Result<Option<(Block, Vec<ExpectedUtxo>)>> {
    // Mock?
    if global_state_lock.cli().network.use_mock_proof() {
        return Ok(Some(
            mock_compose_block(latest_block, global_state_lock, coinbase_timestamp).await,
        ));
    }

    // Work on a previous proposal is reused if and only if it was built on
    // this predecessor and, when a caller's coinbase transaction fits this
    // block now, with that transaction. So a caller who sets a fitting
    // coinbase transaction after a proposal was composed gets a proposal
    // with it, while unsetting it or setting one that does not fit keeps the
    // work.
    //
    // ponytail: the caller's transaction is read here and again when the
    // block transaction is built. A set between the two reads records the
    // wrong hash, which costs one needless rebuild and never a wrong reuse.
    let caller_tx = caller_coinbase_tx(&latest_block, &global_state_lock)
        .await
        .map(|witness| witness.kernel.mast_hash());
    let composer_work = global_state_lock
        .lock_guard()
        .await
        .mining_state
        .composer_work
        .clone()
        .filter(|work| work.predecessor == latest_block.hash())
        .filter(|work| caller_tx.is_none() || caller_tx == work.caller_coinbase_tx);
    let (transaction, composer_utxos, previous, caller_tx) = match composer_work {
        Some(work) => {
            let Some(transaction) = extend_block_transaction(
                &work,
                latest_block.header().height.next(),
                global_state_lock.clone(),
                job_options.clone(),
            )
            .await?
            else {
                return Ok(None);
            };
            (
                transaction,
                work.composer_utxos,
                Some(work.proofs),
                work.caller_coinbase_tx,
            )
        }
        None => {
            let (transaction, composer_utxos) = create_block_transaction(
                &latest_block,
                global_state_lock.clone(),
                coinbase_timestamp,
                job_options.clone(),
            )
            .await?;
            (transaction, composer_utxos, None, caller_tx)
        }
    };

    // Block timestamp must be at least that of the transaction. So don't use
    // coinbase timestamp here, but rather the actual timestamp from the
    // created transaction.
    let block_timestamp = transaction.kernel().timestamp;

    let state = global_state_lock.lock_guard().await;
    if state.chain.tip().hash() != latest_block.hash() {
        return Ok(None);
    }
    let mut composer_witness = state.composer_witness(&latest_block).await?;
    drop(state);
    if let Some(witness) = &mut composer_witness {
        witness.previous = previous;
    }

    let predecessor = latest_block.hash();
    let (block, proofs) = Block::compose(
        latest_block,
        transaction.clone(),
        block_timestamp,
        composer_witness,
        vm_job_queue(),
        job_options,
    )
    .await?;
    if let Some(proofs) = proofs {
        global_state_lock
            .lock_guard_mut()
            .await
            .mining_state
            .composer_work = Some(ComposerWork {
            predecessor,
            block_transaction: transaction,
            composer_utxos: composer_utxos.clone(),
            proofs,
            caller_coinbase_tx: caller_tx,
        });
    }

    Ok(Some((block, composer_utxos)))
}

/// The composer's block transaction with the mempool transactions merged in
/// that pay to extend it, or None when they do not pay the recomposition fee
/// together.
async fn extend_block_transaction(
    work: &ComposerWork,
    next_height: BlockHeight,
    global_state_lock: GlobalStateLock,
    job_options: TritonVmProofJobOptions,
) -> Result<Option<BlockTransaction>> {
    let network = global_state_lock.cli().network;
    let consensus_rule_set = ConsensusRuleSet::infer_from(network, next_height);
    let max_kernel_len = consensus_rule_set.max_recommended_block_tx_kernel_size();
    let newcomers = global_state_lock
        .lock_guard()
        .await
        .mempool()
        .get_transactions_extending_block_transaction(
            work.block_transaction.kernel(),
            consensus_rule_set,
            network,
            max_kernel_len,
            Some(global_state_lock.cli().max_num_compose_mergers.get()),
            global_state_lock.cli().min_fee_per_swbf_leaf,
        );
    let newcomers = mergeable_with_coinbase(work.block_transaction.kernel().timestamp, newcomers);
    let fees = newcomers
        .iter()
        .map(|tx| tx.kernel.fee)
        .sum::<NativeCurrencyAmount>();
    if newcomers.is_empty() || fees < global_state_lock.cli().min_fee_per_recomposition {
        debug!("No transaction pays to extend the block proposal on the current tip");
        return Ok(None);
    }

    let mut rng: StdRng =
        SeedableRng::from_seed(global_state_lock.lock_guard().await.shuffle_seed());
    let mut block_transaction = work.block_transaction.clone();
    for transaction in newcomers {
        info!(
            "Merging transaction with {} inputs and fee {} into the earlier proposal's block transaction",
            transaction.kernel.inputs.len(),
            transaction.kernel.fee
        );
        block_transaction = BlockTransaction::merge_appending(
            block_transaction,
            transaction,
            rng.random(),
            vm_job_queue(),
            job_options.clone(),
            consensus_rule_set,
        )
        .await?;
    }

    Ok(Some(block_transaction))
}

/// How long the composer waits for an RPC caller to replace a coinbase
/// transaction that no longer fits before it composes without one.
const CALLER_COINBASE_TX_WAIT: Duration = Duration::from_secs(1);

async fn compose_block(
    latest_block: Block,
    mut global_state_lock: GlobalStateLock,
    sender: oneshot::Sender<Option<(Block, Vec<ExpectedUtxo>)>>,
    cancel_compose_rx: tokio::sync::watch::Receiver<()>,
    now: Timestamp,
) -> Result<()> {
    let timestamp = max(
        now,
        latest_block.header().timestamp + global_state_lock.cli().network.minimum_block_time(),
    );

    let mut job_options = global_state_lock
        .cli()
        .proof_job_options(TritonVmJobPriority::High);
    job_options.cancel_job_rx = Some(cancel_compose_rx);

    // An RPC caller who sets coinbase transactions hears of the new tip after
    // this node does, so a transaction it set that does not fit this block was
    // built for an older tip. The composer unsets it and gives the caller a
    // moment to set one for this tip. If no transaction fits by then, the
    // composer begins without one and keeps listening: a transaction that fits
    // and arrives later still wins, and the composition that began without it
    // is dropped, which cancels its proof jobs, and begins again. A
    // composition that begins with a fitting transaction is never
    // interrupted; a transaction set while it runs waits for the next
    // composition.
    let mut caller_tx = global_state_lock
        .lock_guard()
        .await
        .mining_state
        .watch_coinbase_tx();
    let stale = caller_tx
        .borrow_and_update()
        .as_ref()
        .map(|tx| tx.kernel.mast_hash());
    let mut late = true;
    if let Some(stale) = stale {
        if caller_coinbase_tx(&latest_block, &global_state_lock)
            .await
            .is_some()
        {
            late = false;
        } else {
            global_state_lock
                .lock_guard_mut()
                .await
                .mining_state
                .unset_coinbase_tx_if(stale);
            late = time::timeout(CALLER_COINBASE_TX_WAIT, caller_tx.wait_for(Option::is_some))
                .await
                .is_err();
        }
    }

    let compose = compose_block_helper(
        latest_block.clone(),
        global_state_lock.clone(),
        timestamp,
        job_options.clone(),
    );
    let composition = if late {
        tokio::pin!(compose);
        loop {
            select! {
                composition = &mut compose => break Some(composition),
                Ok(_) = caller_tx.changed() => {
                    if caller_coinbase_tx(&latest_block, &global_state_lock).await.is_some() {
                        break None;
                    }
                }
            }
        }
    } else {
        Some(compose.await)
    };
    let composed = match composition {
        Some(composition) => composition?,
        None => {
            info!("Coinbase transaction set by RPC caller arrived late; composing again.");
            compose_block_helper(latest_block, global_state_lock, timestamp, job_options).await?
        }
    };

    // Please clap.
    match sender.send(composed) {
        Ok(_) => Ok(()),
        Err(_) => bail!("Composer task failed to send to miner master"),
    }
}

/// Compose a block rapidly using mock proofs.
///
/// Some networks, such as TestnetMock or Regtest, use mock proofs to bypass the
/// expensive proof-generating step. This function may only be used in a testing
/// context.
///
/// No STARK proofs are generated; blocks are accepted by nodes on the same
/// network because use_mock_proof() gates proof verification.
pub(crate) async fn mock_compose_block(
    latest_block: Block,
    global_state_lock: GlobalStateLock,
    coinbase_timestamp: Timestamp,
) -> (Block, Vec<ExpectedUtxo>) {
    let network = global_state_lock.cli().network;
    let next_height = latest_block.header().height.next();
    let gs = global_state_lock.lock_guard().await;
    let composer_parameters = gs.wallet_state.composer_parameters(
        next_height,
        gs.cli().guesser_fraction,
        Default::default(),
        gs.mining_state.overridden_coinbase_distribution(),
    );

    let consensus_rule_set = ConsensusRuleSet::infer_from(network, next_height);
    let max_kernel_len = consensus_rule_set.max_recommended_block_tx_kernel_size();
    let (guesser_address, _) = gs.mining_rewards_address();
    let txs = gs.mempool().get_transactions_for_block_composition(
        consensus_rule_set,
        network,
        max_kernel_len,
        Some(gs.cli().max_num_compose_mergers.get()),
        gs.cli().min_fee_per_swbf_leaf,
    );
    drop(gs);

    if let Some(witness) = caller_coinbase_tx(&latest_block, &global_state_lock).await {
        let coinbase_transaction = MockBlockGenerator::mock_transaction_from_witness(witness);
        let block = MockBlockGenerator::mock_successor_from_coinbase_tx_no_pow(
            latest_block,
            coinbase_transaction,
            guesser_address,
            coinbase_timestamp,
            rand::random(),
            txs,
            network,
        );
        return (block, vec![]);
    }

    let (block, composer_txos) = MockBlockGenerator::mock_successor_no_pow(
        latest_block,
        composer_parameters.clone(),
        guesser_address,
        coinbase_timestamp,
        rand::random(),
        txs,
        global_state_lock.cli().network,
    );

    (
        block,
        composer_parameters.extract_expected_utxos(composer_txos),
    )
}

/// Attempt to mine a valid block for the network.
pub(crate) async fn guess_nonce(
    network: Network,
    block: Block,
    previous_block_header: BlockHeader,
    sender: oneshot::Sender<NewBlockFound>,
    guessing_configuration: GuessingConfiguration,
) {
    // We wrap mining loop with spawn_blocking() because it is a
    // very lengthy and CPU intensive task, which should execute
    // on its own thread(s).
    //
    // Instead of spawn_blocking(), we could start a native OS
    // thread which avoids using one from tokio's threadpool
    // but that doesn't seem a concern for neptune-core.
    // Also we would need to use a oneshot channel to avoid
    // blocking while joining the thread.
    // see: https://ryhl.io/blog/async-what-is-blocking/
    //
    // note: there is no async code inside the mining loop.
    tokio::task::spawn_blocking(move || {
        guess_worker(
            network,
            block,
            previous_block_header,
            sender,
            guessing_configuration,
            None,
        )
    })
    .await
    .unwrap()
}

fn std_rng_from_thread_rng() -> StdRng {
    let mut thread_rng = rand::rng();
    let seed: [u8; 32] = thread_rng.random();
    StdRng::from_seed(seed)
}

/// Guess the nonce in parallel until success.
fn guess_worker(
    network: Network,
    mut block: Block,
    previous_block_header: BlockHeader,
    sender: oneshot::Sender<NewBlockFound>,
    guessing_configuration: GuessingConfiguration,
    override_target_block_interval: Option<Timestamp>,
) {
    let GuessingConfiguration {
        num_guesser_threads,
        address: guesser_address,
        override_rng_seed: rng_seed,
        override_timestamp: now,
        override_version,
        guess_rate,
    } = guessing_configuration;

    let now = now.unwrap_or(Timestamp::now());

    debug!(
        "prev block height: {}, prev block time: {}, now: {}",
        previous_block_header.height, previous_block_header.timestamp, now
    );

    // Following code must match the rules in `[Block::has_proof_of_work]`.
    let should_reset_difficulty =
        Block::should_reset_difficulty(network, now, previous_block_header.timestamp);
    let new_difficulty = if should_reset_difficulty {
        let new_difficulty = network.genesis_difficulty();
        info!(
            "resetting difficulty to genesis: {}. {} seconds elapsed since previous block",
            new_difficulty,
            (now - previous_block_header.timestamp).to_millis() / 1000
        );
        new_difficulty
    } else {
        let target_block_interval =
            override_target_block_interval.unwrap_or(network.target_block_interval());
        difficulty_control(
            now,
            previous_block_header.timestamp,
            previous_block_header.difficulty,
            target_block_interval,
            previous_block_header.height,
        )
    };

    let new_block_height = block.header().height;
    let consensus_rule_set = ConsensusRuleSet::infer_from(network, new_block_height);
    let (target_difficulty, new_cum_pow) = if consensus_rule_set.use_parent_difficulty() {
        (previous_block_header.difficulty, None)
    } else {
        (
            new_difficulty,
            Some(previous_block_header.cumulative_proof_of_work + new_difficulty),
        )
    };

    let threshold = target_difficulty.target();
    let threads_to_use = num_guesser_threads.unwrap_or_else(rayon::current_num_threads);
    debug!(
        "Guessing with {} threads on block {:x} of height {} with {} outputs and difficulty {}. Target: {threshold:x}",
        threads_to_use,
        block.hash(),
        new_block_height,
        block.body().transaction_kernel.outputs.len(),
        target_difficulty,
    );

    // note: this article discusses rayon strategies for mining.
    // https://www.innoq.com/en/blog/2018/06/blockchain-mining-embarrassingly-parallel/
    //
    // note: number of rayon threads can be set with env var RAYON_NUM_THREADS
    // see:  https://docs.rs/rayon/latest/rayon/fn.max_num_threads.html
    block.set_difficulty_related_fields(now, new_difficulty, new_cum_pow);

    block.set_header_guesser_data(guesser_address.into());
    if let Some(version) = override_version {
        block.set_header_version(version);
    }

    assert!(
        !consensus_rule_set.memory_hard_pow(),
        "solving pre-hardfork-beta (memory-hard) proof-of-work is not supported"
    );

    let mast_auth_paths = block.pow_mast_paths();
    let pool = ThreadPoolBuilder::new()
        .num_threads(threads_to_use)
        .build()
        .unwrap();

    let lustration_status = if consensus_rule_set.requires_lustration_status_in_block_header() {
        Some(
            block
                .header()
                .pow
                .lustration_status()
                .expect("Must have lustration status set once required"),
        )
    } else {
        None
    };

    let version = block.header().version;
    let nonce = rng_seed
        .map_or_else(std_rng_from_thread_rng, StdRng::seed_from_u64)
        .random();
    let guesser = BlockGuesser::new(
        mast_auth_paths,
        nonce,
        threshold,
        lustration_status,
        Some(version),
    );

    let num_guesses = AtomicU64::new(0);
    let guessing_started = Instant::now();
    let guess_result = pool.install(|| {
        rayon::iter::repeat(0)
            .map_init(
                || {
                    let mut rng =
                        rng_seed.map_or_else(std_rng_from_thread_rng, StdRng::seed_from_u64);
                    (rng.random::<Digest>(), 0u64)
                },
                |(next_root, uncounted), _i| {
                    guess_nonce_iteration(&guesser, next_root, &sender, uncounted, &num_guesses)
                },
            )
            .find_any(|r| !r.block_not_found())
            .unwrap()
    });

    let seconds_guessing = guessing_started.elapsed().as_secs_f64();
    let guesses_per_second = num_guesses.load(Ordering::Relaxed) as f64 / seconds_guessing;
    guess_rate.store(guesses_per_second as u64, Ordering::Relaxed);
    info!("Guessing at {:.2} MH/s", guesses_per_second / 1e6);

    let pow = match guess_result {
        GuessNonceResult::Cancelled => {
            debug!("Stopping guessing task");
            return;
        }
        GuessNonceResult::NonceFound { pow } => pow,
        GuessNonceResult::BlockNotFound => unreachable!(),
    };

    info!("Found valid block with root ({:x}).", pow.root);

    block.set_header_pow(*pow);

    let timestamp = block.header().timestamp;
    let timestamp_standard = timestamp.standard_format();
    let elapsed_human = (timestamp - previous_block_header.timestamp).format_human_duration();
    let hash = block.hash();
    let height = block.kernel.header.height;
    let num_inputs = block.body().transaction_kernel.inputs.len();
    let num_outputs = block.body().transaction_kernel.outputs.len();
    info!(
        r#"Newly mined block details:
              Height: {height}
                Time: {timestamp_standard} ({timestamp})
Since previous block: {elapsed_human}
              Digest: {hash:x}
Difficulty threshold: {threshold:x}
          Difficulty: {target_difficulty}
           #inputs  : {num_inputs}
 #tx-kernel outputs : {num_outputs}
"#
    );

    let new_block_found = NewBlockFound {
        block: Box::new(block),
    };

    sender
        .send(new_block_found)
        .unwrap_or_else(|_| warn!("Receiver in mining loop closed prematurely"))
}

enum GuessNonceResult {
    NonceFound { pow: Box<BlockPow> },
    BlockNotFound,
    Cancelled,
}
impl GuessNonceResult {
    fn block_not_found(&self) -> bool {
        matches!(self, Self::BlockNotFound)
    }
}

/// Run a single iteration of the mining loop: one guess at the root.
#[inline]
fn guess_nonce_iteration(
    guesser: &BlockGuesser,
    next_root: &mut Digest,
    sender: &oneshot::Sender<NewBlockFound>,
    uncounted_guesses: &mut u64,
    num_guesses: &AtomicU64,
) -> GuessNonceResult {
    // As many roots as the CPU hashes side by side, counting up from the
    // thread's random start: the hash scrambles them, so they need only
    // differ.
    let roots: [Digest; 8] = std::array::from_fn(|_| {
        let root = *next_root;
        next_root.0[0] += BFieldElement::new(1);
        root
    });

    // Count the thread's guesses and look for a cancellation every N hashes.
    *uncounted_guesses += roots.len() as u64;
    if *uncounted_guesses >= 1 << 14 {
        num_guesses.fetch_add(*uncounted_guesses, Ordering::Relaxed);
        *uncounted_guesses = 0;
        if sender.is_canceled() {
            debug!("Guesser was cancelled.");
            return GuessNonceResult::Cancelled;
        }
    }

    match guesser.guess_many(&roots) {
        Some(pow) => GuessNonceResult::NonceFound { pow: Box::new(pow) },
        None => GuessNonceResult::BlockNotFound,
    }
}

/// Make a coinbase transaction rewarding the composer identified by receiving
/// address with the block subsidy minus the guesser fee. The rest, including
/// transaction fees, goes to the guesser.
pub(crate) async fn make_coinbase_transaction_stateless(
    latest_block: &Block,
    composer_parameters: ComposerParameters,
    timestamp: Timestamp,
    vm_job_queue: Arc<TritonVmJobQueue>,
    job_options: TritonVmProofJobOptions,
    consensus_rule_set: ConsensusRuleSet,
) -> Result<(Transaction, TxOutputList)> {
    let network = job_options.job_settings.network();
    let (composer_outputs, transaction_details) = prepare_coinbase_transaction_stateless(
        latest_block,
        composer_parameters,
        timestamp,
        network,
    );

    let witness = transaction_details.primitive_witness();

    info!("Start: generate single proof for coinbase transaction");

    let kernel = witness.kernel.clone();

    let proof = TransactionProofBuilder::new()
        .consensus_rule_set(consensus_rule_set)
        .transaction_details(&transaction_details)
        .primitive_witness(witness)
        .job_queue(vm_job_queue)
        .proof_job_options(job_options)
        .build()
        .await?;

    info!("Done: generating single proof for coinbase transaction");

    let transaction = TransactionBuilder::new()
        .transaction_kernel(kernel)
        .transaction_proof(proof)
        .build()?;

    Ok((transaction, composer_outputs))
}

/// The witness of the coinbase transaction an RPC caller set, if that
/// transaction qualifies for the block after `predecessor`, and `None`
/// otherwise, in which case the composer builds its own.
///
/// Let `h` be the height after `predecessor`. The transaction qualifies if
/// and only if all of the following hold:
///
/// - the consensus rules at `h` allow coinbase inputs;
/// - its mutator set hash is that of the mutator set after `predecessor`;
/// - its coinbase is present and lies in `[0, Block::block_subsidy(h)]`;
/// - its timestamp is at least `predecessor`'s plus the minimum block time;
/// - its timestamp is earlier than now plus [`FUTUREDATING_LIMIT`];
/// - if `predecessor` is at or above the first lustration block, the amount
///   its inputs lustrate is at most `predecessor`'s lustration counter.
///
/// Its witness validates, since the mining state holds only witnesses that
/// do; see [`ValidCoinbaseTx`](crate::state::mining::mining_state::ValidCoinbaseTx).
/// So its fee is non-negative, since the native currency's type script
/// forbids a negative fee beside a coinbase.
pub(crate) async fn caller_coinbase_tx(
    predecessor: &Block,
    global_state_lock: &GlobalStateLock,
) -> Option<PrimitiveWitness> {
    let witness = global_state_lock
        .lock_guard()
        .await
        .mining_state
        .coinbase_tx()?;

    let network = global_state_lock.cli().network;
    let height = predecessor.header().height.next();
    let kernel = &witness.kernel;
    // Before the first lustration block nothing is lustrated, so any
    // transaction lustrates little enough. From then on, a predecessor whose
    // status does not decode admits none.
    let lustrates =
        if predecessor.header().height < ConsensusRuleSet::first_lustration_block(network) {
            true
        } else {
            predecessor
                .header()
                .pow
                .lustration_status()
                .is_ok_and(|status| {
                    kernel
                        .verified_lustration_amount(
                            status.max_lustrating_aocl_leaf_index,
                            ConsensusRuleSet::infer_from(network, height)
                                .fix_lustration_double_counting(),
                        )
                        .is_ok_and(|amount| amount <= status.counter)
                })
        };
    let fits = ConsensusRuleSet::allows_coinbase_inputs(network, height)
        && lustrates
        && predecessor
            .mutator_set_accumulator_after()
            .is_ok_and(|msa| msa.hash() == kernel.mutator_set_hash)
        && kernel.coinbase.is_some_and(|coinbase| {
            !coinbase.is_negative() && coinbase <= Block::block_subsidy(height)
        })
        && kernel.timestamp >= predecessor.header().timestamp + network.minimum_block_time()
        // The block takes the latest timestamp of the transactions it merges,
        // so a transaction from the future would make the block future-dated.
        && kernel.timestamp < Timestamp::now() + FUTUREDATING_LIMIT;
    if !fits {
        info!("Coinbase transaction set by RPC caller does not fit block {height}; not using it.");
        return None;
    }

    Some(witness)
}

/// The transactions of `candidates` that can be merged, in order, into a
/// block transaction with timestamp `coinbase_timestamp`, in that order. That
/// block transaction is the coinbase transaction itself, or the block
/// transaction of an earlier proposal that later ones extend.
///
/// Each merge takes the later of the two timestamps, and the merge proof
/// refuses two timestamps more than 12 hours apart. A refused merge would fail
/// the whole composition, so a transaction that the merges before it would
/// leave too far apart is passed over instead.
fn mergeable_with_coinbase(
    coinbase_timestamp: Timestamp,
    candidates: Vec<Transaction>,
) -> Vec<Transaction> {
    let mut latest = coinbase_timestamp;
    candidates
        .into_iter()
        .filter(|tx| {
            let timestamp = tx.kernel.timestamp;
            let mergeable = BlockTransaction::timestamps_can_merge(latest, timestamp);
            if mergeable {
                latest = latest.max(timestamp);
            } else {
                warn!(
                    "Not merging transaction {}: its timestamp {timestamp} is too far from \
                    the block transaction's {latest}",
                    tx.kernel.txid()
                );
            }
            mergeable
        })
        .collect()
}

/// Enumerates origins of transactions to be merged into a block transaction.
///
/// In the general case, this is (just) the mempool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TxMergeOrigin {
    Mempool,
    #[cfg(test)]
    ExplicitList(Vec<Transaction>),
}

/// Create the transaction that goes into the block template. The transaction is
/// built from the mempool and from the coinbase transaction. Also returns the
/// "sender randomness" used in the coinbase transaction.
pub(crate) async fn create_block_transaction(
    predecessor_block: &Block,
    global_state_lock: GlobalStateLock,
    timestamp: Timestamp,
    job_options: TritonVmProofJobOptions,
) -> Result<(BlockTransaction, Vec<ExpectedUtxo>)> {
    create_block_transaction_from(
        predecessor_block,
        global_state_lock,
        timestamp,
        job_options,
        TxMergeOrigin::Mempool,
    )
    .await
}

/// # Panics
///  - If predecessor has a negative transaction fee
pub(crate) async fn create_block_transaction_from(
    predecessor_block: &Block,
    mut global_state_lock: GlobalStateLock,
    coinbase_timestamp: Timestamp,
    job_options: TritonVmProofJobOptions,
    tx_merge_origin: TxMergeOrigin,
) -> Result<(BlockTransaction, Vec<ExpectedUtxo>)> {
    let predecessor_block_ms = predecessor_block
        .mutator_set_accumulator_after()
        .expect("predecessor should be valid");
    let mutator_set_hash = predecessor_block_ms.hash();
    debug!("Creating block transaction with mutator set hash: {mutator_set_hash}",);

    let mut rng: StdRng =
        SeedableRng::from_seed(global_state_lock.lock_guard().await.shuffle_seed());

    let old_height = predecessor_block.header().height;
    let new_height = old_height.next();
    let composer_parameters = global_state_lock
        .lock_guard()
        .await
        .composer_parameters(new_height);
    let network = global_state_lock.cli().network;
    let new_rules = ConsensusRuleSet::infer_from(network, new_height);

    // A coinbase transaction implies mining. So you *must*
    // be able to create a SingleProof.
    let vm_job_queue = vm_job_queue();
    let proof_job_options = TritonVmProofJobOptionsBuilder::new()
        .template(&job_options)
        .proof_type(TransactionProofType::SingleProof)
        .build();
    let (coinbase_transaction, composer_txos) =
        match caller_coinbase_tx(predecessor_block, &global_state_lock).await {
            Some(witness) => {
                info!("Proving coinbase transaction set by RPC caller");
                let proof = TransactionProofBuilder::new()
                    .consensus_rule_set(new_rules)
                    .primitive_witness_ref(&witness)
                    .job_queue(vm_job_queue.clone())
                    .proof_job_options(proof_job_options.clone())
                    .build()
                    .await?;
                let transaction = Transaction {
                    kernel: witness.kernel,
                    proof,
                };
                (transaction, TxOutputList::default())
            }
            None => {
                make_coinbase_transaction_stateless(
                    predecessor_block,
                    composer_parameters.clone(),
                    coinbase_timestamp,
                    vm_job_queue.clone(),
                    job_options.clone(),
                    new_rules,
                )
                .await?
            }
        };

    // Cap max size of kernel. The mempool accounts for the packing of inputs
    // when applying this limit. The limit does not account for the coinbase
    // transaction, but its built-in headroom more than covers that.
    let max_kernel_len = new_rules.max_recommended_block_tx_kernel_size();

    // Get most valuable transactions from mempool.
    let max_num_mergers = global_state_lock.cli().max_num_compose_mergers.get();
    let min_fee_per_swbf_leaf = global_state_lock.cli().min_fee_per_swbf_leaf;
    let mut transactions_to_merge = match &tx_merge_origin {
        TxMergeOrigin::Mempool => global_state_lock
            .lock_guard()
            .await
            .mempool()
            .get_transactions_for_block_composition(
                new_rules,
                network,
                max_kernel_len,
                Some(max_num_mergers),
                min_fee_per_swbf_leaf,
            ),
        #[cfg(test)]
        TxMergeOrigin::ExplicitList(transactions) => transactions.to_owned(),
    };

    let old_rules = ConsensusRuleSet::infer_from(network, old_height);

    // If no updated single-proof transaction were found in the mempool, try
    // to find one that's not updated, since updating this is faster than
    // producing a new single proof-backed transaction.
    if transactions_to_merge.is_empty()
        && tx_merge_origin == TxMergeOrigin::Mempool
        && single_proof_claims_agree(old_rules, new_rules)
    {
        info!("No synced single-proof tx found for merge. Looking for one to update.");
        let min_gobbling_fee = NativeCurrencyAmount::zero();
        let update_job = global_state_lock
            .lock_guard()
            .await
            .preferred_update_job_from_mempool(min_gobbling_fee, TxUpgradeFilter::match_all())
            .await;
        let update_job = update_job.map(UpgradeJob::UpdateMutatorSetData);
        if let Some(update_job) = update_job {
            let wallet_entropy = global_state_lock
                .lock_guard_mut()
                .await
                .wallet_state
                .wallet_entropy
                .clone();
            let notification_policy = global_state_lock.cli().fee_notification;

            let upgrade_incentive = update_job.upgrade_incentive();
            if let Ok((updated_tx, _)) = update_job
                .upgrade(
                    vm_job_queue.clone(),
                    proof_job_options.clone(),
                    &wallet_entropy,
                    new_height,
                    notification_policy.into(),
                )
                .await
            {
                info!("Successfully updated transaction for merge");

                // Insert updated transaction into mempool, so we don't have to
                // update it again if we build more than one block proposal.
                global_state_lock
                    .lock_guard_mut()
                    .await
                    .mempool_insert(updated_tx.clone(), upgrade_incentive.into())
                    .await;

                transactions_to_merge = vec![updated_tx];
            }
        } else {
            info!("No suitable transaction found for updating.");
        }
    }

    // Ensure we don't mine incompatible transactions from mempool
    if !single_proof_claims_agree(old_rules, new_rules) {
        transactions_to_merge.clear();
    }

    // Before falling back to a nop, check for a synced link transaction with
    // no thruputs in the mempool: fix + merge is much cheaper than
    // nop proof-collection + raise + merge, and it confirms a real
    // transaction.
    if transactions_to_merge.is_empty() && old_rules == new_rules {
        let link_to_fix = global_state_lock
            .lock_guard()
            .await
            .mempool()
            .preferred_link_fix(TxUpgradeFilter::match_all())
            .map(|(link_tx, _)| link_tx.to_owned());
        if let Some(link_tx) = link_to_fix {
            info!("Fixing resolved link transaction from mempool instead of building a nop");
            let fixed = FixJob {
                link_tx,
                consensus_rule_set: new_rules,
            }
            .upgrade(vm_job_queue.clone(), proof_job_options.clone())
            .await?;

            // Insert the fixed transaction into the mempool, so we don't have
            // to fix it again if we build more than one block proposal. It
            // replaces the link under the same txid.
            global_state_lock
                .lock_guard_mut()
                .await
                .mempool_insert(fixed.clone(), UpgradePriority::Irrelevant)
                .await;

            transactions_to_merge = vec![fixed];
        }
    }

    let coinbase_tx_timestamp = coinbase_transaction.kernel.timestamp;
    transactions_to_merge = mergeable_with_coinbase(coinbase_tx_timestamp, transactions_to_merge);

    // If necessary, populate list with nop-tx.
    // Guarantees that some merge happens in below loop, which sets merge-bit.
    // The nop takes the coinbase transaction's timestamp, so the two merge.
    if transactions_to_merge.is_empty() {
        info!("Creating nop transaction to set merge bit through a merge");
        let nop = TransactionDetails::nop(
            predecessor_block_ms,
            coinbase_tx_timestamp,
            global_state_lock.cli().network,
        );
        let nop = nop.primitive_witness();

        let proof = TransactionProofBuilder::new()
            .consensus_rule_set(new_rules)
            .primitive_witness_ref(&nop)
            .job_queue(vm_job_queue.clone())
            .proof_job_options(proof_job_options)
            .build()
            .await?;
        let nop = Transaction {
            kernel: nop.kernel,
            proof,
        };

        // Insert nop transaction into mempool, so we don't have to build it
        // again if we build more than one block proposal.
        global_state_lock
            .lock_guard_mut()
            .await
            .mempool_insert(nop.clone(), UpgradePriority::Irrelevant)
            .await;

        // Did a transaction appear in the mempool *while* we built the nop
        // if so, use that one!
        let txs_from_mempool = global_state_lock
            .lock_guard()
            .await
            .mempool()
            .get_transactions_for_block_composition(
                new_rules,
                network,
                max_kernel_len,
                Some(max_num_mergers),
                min_fee_per_swbf_leaf,
            );

        let txs_from_mempool = mergeable_with_coinbase(coinbase_tx_timestamp, txs_from_mempool);
        transactions_to_merge = if txs_from_mempool.is_empty()
            || !single_proof_claims_agree(old_rules, new_rules)
        {
            vec![nop]
        } else {
            info!("Found synced transaction in mempool after building nop. Using mempool transaction instead!");
            txs_from_mempool
        };
    }

    let num_merges = transactions_to_merge.len();
    let mut block_transaction = BlockOrRegularTransaction::from(coinbase_transaction);
    for (i, tx_to_include) in transactions_to_merge.into_iter().enumerate() {
        info!("Merging transaction {} / {}", i + 1, num_merges);
        info!(
            "Merging tx with {} inputs, {} outputs. With fee {}.",
            tx_to_include.kernel.inputs.len(),
            tx_to_include.kernel.outputs.len(),
            tx_to_include.kernel.fee
        );
        block_transaction = BlockTransaction::merge(
            block_transaction,
            tx_to_include,
            rng.random(),
            vm_job_queue.clone(),
            job_options.clone(),
            new_rules,
        )
        .await?
        .into(); // fix #579.  propagate error up.
    }

    let own_expected_utxos = composer_parameters.extract_expected_utxos(composer_txos);

    Ok((
        block_transaction
            .try_into()
            .expect("Must have merged at least once"),
        own_expected_utxos,
    ))
}

///
///
/// Locking:
///   * acquires `global_state_lock` for write
pub(crate) async fn mine(
    mut from_main: mpsc::Receiver<MainToMiner>,
    to_main: mpsc::Sender<MinerToMain>,
    mut global_state_lock: GlobalStateLock,
) -> Result<()> {
    // Set PoW guessing to restart every N seconds, if it has been started. Only
    // the guesser task may set this to actually resolve, as this will otherwise
    // abort e.g. the composer.
    const GUESSING_RESTART_INTERVAL_IN_SECONDS: u64 = 30;

    // we disable the initial sleep when invoked for unit tests.
    #[cfg(not(test))]
    {
        // Wait before starting mining task to ensure that peers have sent us
        // information about their latest blocks. This should prevent the client
        // from finding blocks that will later be orphaned.
        // RegTest has no real peers to sync from, so a short sleep suffices.
        let initial_sleep_secs = if global_state_lock.cli().network.is_reg_test() {
            1
        } else {
            60
        };
        tracing::info!(
            "sleeping for {} seconds while node initializes",
            initial_sleep_secs
        );
        tokio::time::sleep(Duration::from_secs(initial_sleep_secs)).await;
    }

    let cli_args = global_state_lock.cli().clone();
    let network = cli_args.network;

    let guess_restart_interval = Duration::from_secs(GUESSING_RESTART_INTERVAL_IN_SECONDS);
    let guess_rate = Arc::new(AtomicU64::new(0));
    let infinite = Duration::from_secs(u32::MAX.into());
    let guess_restart_timer = time::sleep(infinite);
    tokio::pin!(guess_restart_timer);

    let mut pause_mine = false;
    let mut wait_for_confirmation = false;
    let mut nothing_to_compose = false;
    let mut coinbase_tx_changes = global_state_lock
        .lock_guard()
        .await
        .mining_state
        .watch_coinbase_tx();
    loop {
        // Ensure restart timer doesn't resolve again, without guesser
        // task actually being spawned.
        guess_restart_timer
            .as_mut()
            .reset(tokio::time::Instant::now() + infinite);

        // Prevent isolated mining on main net
        let is_connected =
            !global_state_lock.peers().is_empty() || !global_state_lock.cli().network.is_main();
        let is_syncing = global_state_lock
            .lock(|s| s.net.sync_anchor.is_some())
            .await;
        if !is_connected {
            const WAIT_TIME_WHEN_DISCONNECTED_IN_SECONDS: u64 = 5;
            global_state_lock.set_mining_status_to_inactive().await;
            warn!("Not mining because main net client has no connections.");
            sleep(Duration::from_secs(WAIT_TIME_WHEN_DISCONNECTED_IN_SECONDS)).await;
            continue;
        }

        let (guesser_tx, guesser_rx) = oneshot::channel::<NewBlockFound>();
        let (composer_tx, composer_rx) = oneshot::channel::<Option<(Block, Vec<ExpectedUtxo>)>>();

        let proposal_meets_threshold = global_state_lock
            .lock_guard()
            .await
            .current_block_proposal_meets_threshold();
        let should_guess = !wait_for_confirmation
            && cli_args.guess
            && proposal_meets_threshold
            && !is_syncing
            && !pause_mine;
        let guesser_task: Option<JoinHandle<()>> = if should_guess {
            let proposal = global_state_lock
                .lock_guard()
                .await
                .mining_state
                .block_proposal
                .expect("Block proposal must be present when guesser threshold is met")
                .clone();

            let guesses_per_second =
                Some(guess_rate.load(Ordering::Relaxed)).filter(|&rate| rate > 0);
            global_state_lock
                .set_mining_status_to_guessing(&proposal, guesses_per_second)
                .await;

            let (guesser_address, _) = global_state_lock
                .lock_guard()
                .await
                .mining_rewards_address();

            let latest_block_header = global_state_lock
                .lock(|s| s.chain.tip().header().to_owned())
                .await;
            let guesser_task = guess_nonce(
                network,
                proposal,
                latest_block_header,
                guesser_tx,
                GuessingConfiguration {
                    num_guesser_threads: cli_args.guesser_threads,
                    address: guesser_address,
                    override_rng_seed: None,
                    override_timestamp: None,
                    override_version: cli_args.guesser_version.map(BFieldElement::new),
                    guess_rate: guess_rate.clone(),
                },
            );

            // Only run for N seconds to allow for updating of block's timestamp
            // and difficulty. And for getting more favorable block proposals.
            guess_restart_timer
                .as_mut()
                .reset(tokio::time::Instant::now() + guess_restart_interval);

            Some(tokio::task::spawn(guesser_task))
        } else {
            None
        };

        let (cancel_compose_tx, cancel_compose_rx) = tokio::sync::watch::channel(());

        let compose = cli_args.compose;
        let mut composer_task = if !wait_for_confirmation
            && compose
            && guesser_task.is_none()
            && !is_syncing
            && !pause_mine
            && is_connected
            && !nothing_to_compose
        {
            global_state_lock.set_mining_status_to_composing().await;

            let tip = global_state_lock.lock(|s| s.chain.tip().clone()).await;
            let compose_task = compose_block(
                tip,
                global_state_lock.clone(),
                composer_tx,
                cancel_compose_rx,
                Timestamp::now(),
            );

            tokio::task::spawn(compose_task)
        } else {
            // Look for transactions worth a new proposal again later.
            if nothing_to_compose {
                guess_restart_timer
                    .as_mut()
                    .reset(tokio::time::Instant::now() + guess_restart_interval);
            }
            tokio::spawn(async { Ok(()) })
        };

        let mut restart_guessing = false;
        let mut stop_guessing = false;
        let mut stop_composing = false;
        let mut stop_looping = false;

        // Await a message from either the worker task or from the main loop,
        // or the restart of the guesser-task.
        select! {
            _ = &mut guess_restart_timer => {
                restart_guessing = true;
                nothing_to_compose = false;
            }
            // A composer with nothing to compose tries again at once when an
            // RPC caller sets a coinbase transaction, rather than at the next
            // restart. A running composer listens for the change itself. A
            // running guesser is restarted, as by the timer, so that it is not
            // left running beside the next one.
            Ok(()) = coinbase_tx_changes.changed(), if nothing_to_compose => {
                restart_guessing = true;
                nothing_to_compose = false;
            }
            Ok(Err(e)) = &mut composer_task => {

                match e.root_cause().downcast_ref::<CreateProofError>() {
                    // address issue 579.
                    //
                    // check if error indicates job was cancelled. If so,
                    // simply log and continue, but ignore the error.
                    //
                    // this is a fail-safe and appears unreachable for present
                    // codebase during normal mining-loop operation.
                    //
                    // job cancellation can occur any time that the cancellation
                    // channel Sender gets dropped, which occurs if
                    // composer_task gets aborted which occurs if any other
                    // branch of this select!{} resolves first.  Common causes
                    // are NewBlock and NewBlockProposal messages from main.
                    //
                    // HOWEVER: if the composer_task is aborted because another
                    // branch of the select resolves first then this branch
                    // should not execute making this check unnecessary.
                    //
                    // The remaining sources of cancellation are:
                    // 1. mining loop exits, eg during graceful shutdown.
                    // 2. some future change to codebase
                    Some(CreateProofError::JobHandleError(JobHandleError::JobCancelled)) => {
                        debug!("composer job was cancelled. continuing normal operation");
                    }
                    _ => {
                        // Ensure graceful shutdown in case of error during composition.
                        stop_composing = true;
                        error!("Composition failed: {}", e);
                        to_main.send(MinerToMain::Shutdown(COMPOSITION_FAILED_EXIT_CODE)).await?;
                    }
                }
            },

            Some(main_message) = from_main.recv() => {
                debug!("Miner received message type: {}", main_message.get_type());
                nothing_to_compose = false;

                match main_message {
                    MainToMiner::Shutdown => {
                        debug!("Miner shutting down.");

                        stop_guessing = true;
                        stop_composing = true;
                        stop_looping = true;
                    }
                    MainToMiner::NewBlock => {
                        stop_guessing = true;
                        stop_composing = true;

                        info!("Miner task received notification about new block");
                    }
                    MainToMiner::NewBlockProposal => {
                        stop_guessing = true;
                        stop_composing = true;

                        info!("Miner received message about new block proposal for guessing.");
                    }
                    MainToMiner::WaitForContinue => {
                        stop_guessing = true;
                        stop_composing = true;

                        wait_for_confirmation = true;
                    }
                    MainToMiner::Continue => {
                        wait_for_confirmation = false;
                    }
                    MainToMiner::StopMining => {
                        pause_mine = true;

                        stop_guessing = true;
                        stop_composing = true;
                    }
                    MainToMiner::StartMining => {
                        pause_mine = false;
                    }
                    MainToMiner::StopSyncing => {
                        // no need to do anything here.  Mining will
                        // resume or not at top of loop depending on
                        // pause_mine and syncing variables.
                    }
                    MainToMiner::StartSyncing => {
                        // when syncing begins, we must halt the mining
                        // task.  But we don't change the pause_mine
                        // variable, because it reflects the logical on/off
                        // of mining, which syncing can temporarily override
                        // but not alter the setting.
                        stop_guessing = true;
                        stop_composing = true;
                    }
                }
            }
            new_composition = composer_rx => {
                stop_composing = true;

                match new_composition {
                    Ok(Some((new_block_proposal, composer_utxos))) => {
                        to_main.send(MinerToMain::BlockProposal(Box::new((new_block_proposal, composer_utxos)))).await?;
                        wait_for_confirmation = true;
                    },
                    Ok(None) => {
                        debug!("No better block proposal can be composed now");
                        nothing_to_compose = true;
                    },
                    Err(e) => warn!("composing task was cancelled prematurely. Got: {}", e),
                };
            }
            new_block = guesser_rx => {
                stop_guessing = true;

                match new_block {
                    Err(err) => {
                        warn!("Mining task was cancelled prematurely. Got: {}", err);
                    }
                    Ok(new_block_found) => {
                        debug!("Worker task reports new block of height {}", new_block_found.block.kernel.header.height);

                        // Sanity check, remove for more efficient mining.
                        // The below PoW check could fail due to race conditions. So we don't panic,
                        // we only ignore what the worker task sent us.
                        let latest_block = global_state_lock
                            .lock(|s| s.chain.tip().to_owned())
                            .await;

                        if !new_block_found.block.has_proof_of_work(cli_args.network, latest_block.header()) {
                            error!("Own mined block did not have valid PoW Discarding.");
                        } else if !new_block_found.block.is_valid(&latest_block, Timestamp::now(), global_state_lock.cli().network).await {
                                // Block could be invalid if for instance the proof and proof-of-work
                                // took less time than the minimum block time.
                                error!("Found block with valid proof-of-work but block is invalid.");
                        } else {

                            info!("Found new {} block with block height {}. Hash: {:x}", global_state_lock.cli().network, new_block_found.block.kernel.header.height, new_block_found.block.hash());

                            to_main.send(MinerToMain::NewBlockFound(new_block_found)).await?;

                            wait_for_confirmation = true;
                        }
                    },
                };
            }
        }

        if restart_guessing {
            if let Some(gt) = &guesser_task {
                gt.abort();
                debug!("Abort-signal sent to guesser worker.");
                debug!("Restarting guesser task with new parameters");
            }
        }
        if stop_guessing {
            if let Some(gt) = &guesser_task {
                gt.abort();
                debug!("Abort-signal sent to guesser worker.");
            }
            global_state_lock.set_mining_status_to_inactive().await;
        }
        if stop_composing {
            if !composer_task.is_finished() {
                cancel_compose_tx.send(())?;
                debug!("Cancel signal sent to composer worker.");
            }
            // avoid duplicate call if stop_guessing is also true.
            if !stop_guessing {
                global_state_lock.set_mining_status_to_inactive().await;
            }
        }

        if stop_looping {
            break;
        }
    }
    debug!("Miner shut down gracefully.");
    Ok(())
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub(crate) mod tests {
    use std::hint::black_box;

    use itertools::Itertools;
    use macro_rules_attr::apply;
    use neptune_consensus::block::block_appendix::BlockAppendix;
    use neptune_consensus::block::validity::swbf_update::leaf::CorrectSwbfUpdate;
    use neptune_consensus::proof_abstractions::triton_vm_job_queue::TritonVmJobQueue;
    use neptune_consensus::proof_abstractions::tx_proving_capability::TxProvingCapability;
    use neptune_consensus::proof_abstractions::verifier::verify;
    use neptune_consensus::transaction::test_helpers::make_mock_transaction_with_mutator_set_hash;
    use neptune_consensus::transaction::validity::single_proof::single_proof_claim;
    use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;
    use neptune_job_queue::errors::JobHandleError;
    use neptune_mempool::tx_upgrade_filter::TxUpgradeFilter;
    use neptune_mempool::upgrade_priority::UpgradePriority;
    use neptune_mutator_set::test_shared::pseudorandom_addition_record;
    use neptune_primitives::block_height::BlockHeight;
    use neptune_primitives::difficulty_control::Difficulty;
    use neptune_primitives::mast_hash::MastHash;
    use neptune_primitives::network::Network;
    use neptune_primitives::timestamp::Timestamp;
    use neptune_wallet::address::generation_address::GenerationReceivingAddress;
    use neptune_wallet::address::generation_address::GenerationSpendingKey;
    use neptune_wallet::address::symmetric_key::SymmetricKey;
    use neptune_wallet::address::ReceivingAddress;
    use neptune_wallet::coinbase_distribution::CoinbaseDistribution;
    use neptune_wallet::coinbase_distribution::CoinbaseOutput;
    use neptune_wallet::fee_notification_policy::FeeNotificationPolicy;
    use neptune_wallet::transaction_output::TxOutput;
    use neptune_wallet::wallet_entropy::WalletEntropy;
    use num_bigint::BigUint;
    use num_traits::One;
    use num_traits::Pow;
    use num_traits::Zero;
    use tracing_test::traced_test;

    use super::*;
    use crate::application::config::cli_args;
    use crate::application::loops::mine_loop::mock_block_generator::MockBlockGenerator;
    use crate::state::mining::mining_state::ValidCoinbaseTx;
    use crate::state::mining::mining_status::MiningStatus;
    use crate::state::transaction::tx_creation_config::TxCreationConfig;
    use crate::state::GlobalState;
    use crate::tests::shared::blocks::fake_valid_deterministic_successor;
    use crate::tests::shared::blocks::guess_for_tests;
    use crate::tests::shared::dummy_expected_utxo;
    use crate::tests::shared::globalstate::mock_genesis_global_state;
    use crate::tests::shared::mock_tx::make_mock_block_transaction_with_mutator_set_hash_and_proof_size;
    use crate::tests::shared::wait_until;
    use crate::tests::shared_tokio_runtime;
    use crate::MINER_CHANNEL_CAPACITY;

    /// Produce a transaction that allocates the given fraction of the block
    /// subsidy to the wallet in two UTXOs, one time-locked and one liquid.
    pub(crate) async fn make_coinbase_transaction_from_state(
        latest_block: &Block,
        global_state: &GlobalState,
        timestamp: Timestamp,
        job_options: TritonVmProofJobOptions,
    ) -> Result<(Transaction, Vec<ExpectedUtxo>)> {
        // It's important to use the input `latest_block` here instead of
        // reading it from state, since that could, because of a race condition
        // lead to an inconsistent witness higher up in the call graph. This is
        // done to avoid holding a read-lock throughout this function.
        let next_block_height: BlockHeight = latest_block.header().height.next();
        let vm_job_queue = vm_job_queue();

        let composer_parameters = global_state.composer_parameters(next_block_height);
        let network = global_state.cli().network;
        let consensus_rule_set = ConsensusRuleSet::infer_from(network, next_block_height);
        let (transaction, composer_outputs) = make_coinbase_transaction_stateless(
            latest_block,
            composer_parameters.clone(),
            timestamp,
            vm_job_queue,
            job_options,
            consensus_rule_set,
        )
        .await?;

        let own_expected_utxos = composer_parameters.extract_expected_utxos(composer_outputs);

        Ok((transaction, own_expected_utxos))
    }

    /// Produce a transaction that allocates the given fraction of the block
    /// subsidy to the wallet in two UTXOs, one time-locked and one liquid.
    pub(crate) async fn make_coinbase_transaction_from_state_lock(
        latest_block: &Block,
        global_state: &GlobalStateLock,
        timestamp: Timestamp,
        job_options: TritonVmProofJobOptions,
    ) -> Result<(Transaction, Vec<ExpectedUtxo>)> {
        let global_state = global_state.lock_guard().await;
        make_coinbase_transaction_from_state(latest_block, &global_state, timestamp, job_options)
            .await
    }

    /// Estimates the hash rate in number of hashes per milliseconds
    async fn estimate_own_hash_rate(
        target_block_interval: Timestamp,
        num_outputs: usize,
        proof_size: usize,
    ) -> f64 {
        let network = Network::RegTest;
        let mut rng = rand::rng();
        let global_state_lock = mock_genesis_global_state(
            2,
            WalletEntropy::devnet_wallet(),
            cli_args::Args::default_with_network(network),
        )
        .await;

        let previous_block = global_state_lock.lock_guard().await.chain.tip().clone();

        let (transaction, _coinbase_utxo_info) = {
            let outputs = (0..num_outputs)
                .map(|_| pseudorandom_addition_record(rng.random()))
                .collect_vec();
            (
                make_mock_block_transaction_with_mutator_set_hash_and_proof_size(
                    vec![],
                    outputs,
                    previous_block
                        .mutator_set_accumulator_after()
                        .unwrap()
                        .hash(),
                    proof_size,
                ),
                dummy_expected_utxo(),
            )
        };
        let start_time = Timestamp::now();
        let block = Block::block_template_invalid_proof(
            &previous_block,
            transaction,
            start_time,
            Some(target_block_interval),
            network,
        );
        let mast_auth_paths = block.pow_mast_paths();
        let threshold = previous_block.header().difficulty.target();
        let num_iterations_launched = 1_000_000;
        let tick = std::time::SystemTime::now();

        let (worker_task_tx, worker_task_rx) = oneshot::channel::<NewBlockFound>();
        let lustration_status = block.header().pow.lustration_status().ok();
        let version = block.header().version;
        let guesser = BlockGuesser::new(
            mast_auth_paths,
            rng.random(),
            threshold,
            lustration_status,
            Some(version),
        );
        let num_guesses = AtomicU64::new(0);
        let num_iterations_run =
            rayon::iter::IntoParallelIterator::into_par_iter(0..num_iterations_launched)
                .map_init(
                    || (std_rng_from_thread_rng().random::<Digest>(), 0u64),
                    |(next_root, uncounted), _i| {
                        guess_nonce_iteration(
                            &guesser,
                            next_root,
                            &worker_task_tx,
                            uncounted,
                            &num_guesses,
                        );
                    },
                )
                .count();
        drop(worker_task_rx);

        let time_spent_mining = tick.elapsed().unwrap();

        (num_iterations_run as f64) / (time_spent_mining.as_millis() as f64)
    }

    /// Estimate the time it takes to prepare a block so we can start guessing
    /// nonces.
    async fn estimate_block_preparation_time_invalid_proof() -> f64 {
        let network = Network::Main;
        let genesis_block = Block::genesis(network);
        let guesser_fee_fraction = 0.0;
        let cli_args = cli_args::Args {
            guesser_fraction: guesser_fee_fraction,
            network,
            ..Default::default()
        };

        let global_state_lock =
            mock_genesis_global_state(2, WalletEntropy::devnet_wallet(), cli_args).await;
        let tick = std::time::SystemTime::now();
        let (transaction, _coinbase_utxo_info) = make_coinbase_transaction_from_state_lock(
            &genesis_block,
            &global_state_lock,
            network.launch_date(),
            global_state_lock
                .cli()
                .proof_job_options_primitive_witness(),
        )
        .await
        .unwrap();
        let transaction = BlockTransaction::upgrade(transaction);

        let in_seven_months = network.launch_date() + Timestamp::months(7);
        let block = Block::block_template_invalid_proof(
            &genesis_block,
            transaction,
            in_seven_months,
            None,
            network,
        );
        let tock = tick.elapsed().unwrap().as_millis() as f64;
        black_box(block);
        tock
    }

    async fn make_transaction(
        send_amount: NativeCurrencyAmount,
        state: &GlobalStateLock,
        timestamp: Timestamp,
    ) -> Transaction {
        let mut rng = StdRng::seed_from_u64(u64::from_str_radix("2350404", 6).unwrap());

        let key = state
            .lock_guard()
            .await
            .wallet_state
            .wallet_entropy
            .nth_generation_spending_key_for_tests(0);
        let output_to_alice = TxOutput::offchain_native_currency(
            send_amount,
            rng.random(),
            key.to_address().into(),
            false,
        );
        let config = TxCreationConfig::default()
            .recover_change_off_chain(key.into())
            .with_prover_capability(TxProvingCapability::SingleProof);
        let consensus_rule_set = state.lock_guard().await.consensus_rule_set();
        let tx_from_alice = state
            .api()
            .tx_initiator_internal()
            .create_transaction(
                vec![output_to_alice].into(),
                NativeCurrencyAmount::coins(1),
                timestamp,
                config,
                consensus_rule_set,
            )
            .await
            .unwrap()
            .transaction;

        tx_from_alice.into()
    }

    #[traced_test]
    #[apply(shared_tokio_runtime)]
    async fn can_make_block_transaction_from_outdated_single_proof() {
        // scenario: Alice has an outdated transaction in her mempool which she
        // must use to create a block transaction by first updating the
        // transaction and then merging it into the coinbase transaction.
        let network = Network::Testnet(42);
        let mut alice = mock_genesis_global_state(
            2,
            WalletEntropy::devnet_wallet(),
            cli_args::Args::default_with_network(network),
        )
        .await;

        // Insert transaction into mempool
        let genesis_block = Block::genesis(network);
        let now = genesis_block.kernel.header.timestamp + Timestamp::months(7);
        let amt_to_alice = NativeCurrencyAmount::coins(4);
        let tx_from_alice = make_transaction(amt_to_alice, &alice, now).await;
        {
            let mut alice = alice.lock_guard_mut().await;
            alice.mock_mempool_time(now);
            alice
                .mempool_insert(tx_from_alice.clone(), UpgradePriority::Irrelevant)
                .await;
        }

        // Update state with block that does not include mempool-transaction
        let block1 = fake_valid_deterministic_successor(&genesis_block, network).await;
        alice.set_new_tip(block1.clone()).await.unwrap();

        assert!(
            alice
                .lock_guard_mut()
                .await
                .mempool()
                .preferred_update(TxUpgradeFilter::match_all())
                .is_some(),
            "Must have unsynced tx in mempool"
        );
        assert!(
            alice
                .lock_guard_mut()
                .await
                .mempool()
                .get_transactions_for_block_composition(
                    ConsensusRuleSet::default(),
                    network,
                    10_000_000,
                    None,
                    NativeCurrencyAmount::zero()
                )
                .is_empty(),
            "May not have synced tx in mempool"
        );

        // Create block transaction for block 2 and verify that Alice's non-
        // synced transaction gets picked up -- by the way of an update followed
        // by a merge with the coinbase transaction.
        let now = now + Timestamp::hours(1);
        let (block2_tx, _) = create_block_transaction_from(
            &block1,
            alice.clone(),
            now,
            TritonVmProofJobOptions::default_with_network(network),
            TxMergeOrigin::Mempool,
        )
        .await
        .unwrap();

        assert!(
            tx_from_alice.kernel.inputs.iter().all(|y| block2_tx
                .kernel()
                .inputs
                .iter()
                .any(|x| x.absolute_indices == y.absolute_indices)),
            "All inputs from Alice's transaction must be present block transaction"
        );
        assert_eq!(
            1,
            block2_tx.kernel().inputs.len(),
            "Block tx must have exactly one input from Alice's tx"
        );

        assert!(
            !alice
                .lock_guard_mut()
                .await
                .mempool()
                .get_transactions_for_block_composition(
                    ConsensusRuleSet::default(),
                    network,
                    10_000_000,
                    None,
                    NativeCurrencyAmount::zero()
                )
                .is_empty(),
            "Updated transaction must have been inserted into mempool"
        );
    }

    #[traced_test]
    #[apply(shared_tokio_runtime)]
    async fn block_proposal_for_height_one_is_valid_for_various_guesser_fee_fractions() {
        // Verify that a block template made with transaction from the mempool is a valid block
        let network = Network::Testnet(42);
        let consensus_rule_set = ConsensusRuleSet::infer_from(network, BlockHeight::genesis());
        let mut alice = mock_genesis_global_state(
            2,
            WalletEntropy::devnet_wallet(),
            cli_args::Args::default_with_network(network),
        )
        .await;
        let genesis_block = Block::genesis(network);
        let now = genesis_block.kernel.header.timestamp + Timestamp::months(7);
        assert!(
            !alice
                .lock_guard()
                .await
                .get_wallet_status_for_tip()
                .await
                .confirmed_available_balance(genesis_block.header().height, now)
                .is_zero(),
            "Assumed to be premine-recipient"
        );

        let amt_to_alice = NativeCurrencyAmount::coins(4);
        let tx_from_alice = make_transaction(amt_to_alice, &alice, now).await;

        for guesser_fee_fraction in [0f64, 0.5, 1.0] {
            // Verify constructed coinbase transaction and block template when mempool is empty
            assert!(
                alice.lock_guard().await.mempool().is_empty(),
                "Mempool must be empty at start of loop"
            );

            let mut cli = cli_args::Args::default_with_network(network);
            cli.second_parse().unwrap();
            cli.guesser_fraction = guesser_fee_fraction;
            alice.set_cli(cli.clone()).await;
            let (transaction_empty_mempool, coinbase_utxo_info) = {
                create_block_transaction(
                    &genesis_block,
                    alice.clone(),
                    now,
                    TritonVmProofJobOptions::default_with_network(network),
                )
                .await
                .unwrap()
            };
            assert!(
                coinbase_utxo_info.is_empty(),
                "Default composer UTXO notification policy is onchain. \
             So no expected UTXOs should be returned here."
            );

            let cb_txkmh = transaction_empty_mempool.kernel().mast_hash();
            let cb_tx_claim = single_proof_claim(cb_txkmh, consensus_rule_set);
            assert!(
                verify(
                    cb_tx_claim,
                    transaction_empty_mempool
                        .proof()
                        .clone()
                        .into_single_proof()
                        .clone(),
                    network,
                )
                .await,
                "Transaction proof for coinbase transaction must be valid."
            );

            let num_coinbase_outputs = if guesser_fee_fraction == 1.0 { 0 } else { 2 };
            assert_eq!(
                num_coinbase_outputs,
                transaction_empty_mempool.kernel().outputs.len(),
                "Coinbase transaction with empty mempool must have exactly {num_coinbase_outputs} outputs"
            );
            assert!(
                transaction_empty_mempool.kernel().inputs.is_empty(),
                "Coinbase transaction with empty mempool must have zero inputs"
            );
            let (block_1_empty_mempool, _) = Block::compose(
                genesis_block.clone(),
                transaction_empty_mempool,
                now,
                alice
                    .lock_guard()
                    .await
                    .composer_witness(&genesis_block)
                    .await
                    .unwrap(),
                TritonVmJobQueue::get_instance(),
                TritonVmProofJobOptions::default_with_network(network),
            )
            .await
            .unwrap();
            assert!(
                block_1_empty_mempool
                    .is_valid(&genesis_block, now, network)
                    .await,
                "Block template created by miner with empty mempool must be valid"
            );

            {
                let mut alice_gsm = alice.lock_guard_mut().await;
                alice_gsm.mempool_clear().await;
                alice_gsm
                    .mempool_insert(tx_from_alice.clone(), UpgradePriority::Critical)
                    .await;
            }

            // Build transaction for block
            let (transaction_non_empty_mempool, _new_coinbase_sender_randomness) = {
                create_block_transaction(
                    &genesis_block,
                    alice.clone(),
                    now,
                    TritonVmProofJobOptions::default_with_network(network),
                )
                .await
                .unwrap()
            };

            let num_outputs_after_merge = num_coinbase_outputs + 2;
            assert_eq!(
                num_outputs_after_merge,
                transaction_non_empty_mempool.kernel().outputs.len(),
                "Transaction for block with non-empty mempool must contain {num_coinbase_outputs} outputs from coinbase, \
                send output, and change output"
            );
            assert_eq!(
                1,
                transaction_non_empty_mempool.kernel().inputs.len(),
                "Transaction for block with non-empty mempool must contain one input: the genesis UTXO being spent"
            );

            // Build and verify block template
            let (block_1_nonempty_mempool, _) = Block::compose(
                genesis_block.clone(),
                transaction_non_empty_mempool,
                now,
                alice
                    .lock_guard()
                    .await
                    .composer_witness(&genesis_block)
                    .await
                    .unwrap(),
                TritonVmJobQueue::get_instance(),
                TritonVmProofJobOptions::default_with_network(network),
            )
            .await
            .unwrap();
            assert!(
                block_1_nonempty_mempool
                    .is_valid(&genesis_block, now + Timestamp::seconds(2), network)
                    .await,
                "Block template created by miner with non-empty mempool must be valid"
            );

            alice.lock_guard_mut().await.mempool_clear().await;
        }
    }

    #[traced_test]
    #[apply(shared_tokio_runtime)]
    async fn block_proposal_for_height_two_is_valid() {
        // Verify that block proposals of both height 1 and 2 are valid.
        let network = Network::Testnet(42);

        // force SingleProof capability.
        let cli = cli_args::Args {
            tx_proving_capability: Some(TxProvingCapability::SingleProof),
            network,
            ..Default::default()
        };

        let mut alice = mock_genesis_global_state(2, WalletEntropy::devnet_wallet(), cli).await;
        let genesis_block = Block::genesis(network);
        let mocked_now = genesis_block.header().timestamp + Timestamp::months(7);

        assert!(
            alice.lock_guard().await.mempool().is_empty(),
            "Mempool must be empty at start of test"
        );
        let (sender_1, receiver_1) = oneshot::channel();
        let (_cancel_compose_tx, cancel_compose_rx) = tokio::sync::watch::channel(());
        compose_block(
            genesis_block.clone(),
            alice.clone(),
            sender_1,
            cancel_compose_rx.clone(),
            mocked_now,
        )
        .await
        .unwrap();
        let (mut block_1, _) = receiver_1.await.unwrap().unwrap();
        let validation_result = block_1.validate(&genesis_block, mocked_now, network).await;
        assert!(validation_result.is_ok(), "{:?}", validation_result);

        assert!(
            !alice.lock_guard().await.mempool().is_empty(),
            "Mempool must be non-empty after insertion of nop-transaction, and prior to update of tip"
        );

        guess_for_tests(&mut block_1, &alice).await;
        alice.set_new_tip(block_1.clone()).await.unwrap();

        let (sender_2, receiver_2) = oneshot::channel();

        compose_block(
            block_1.clone(),
            alice.clone(),
            sender_2,
            cancel_compose_rx,
            mocked_now,
        )
        .await
        .unwrap();
        let (block_2, _) = receiver_2.await.unwrap().unwrap();
        assert!(block_2.is_valid(&block_1, mocked_now, network).await);
    }

    #[traced_test]
    #[apply(shared_tokio_runtime)]
    async fn composer_absorbs_a_new_fee_paying_transaction_into_its_proposal() {
        let network = Network::Testnet(42);
        let mut alice = mock_genesis_global_state(
            2,
            WalletEntropy::devnet_wallet(),
            cli_args::Args::default_with_network(network),
        )
        .await;
        let cli = alice.cli().clone();
        let genesis_block = Block::genesis(network);
        let now = genesis_block.header().timestamp + Timestamp::months(7);
        let job_options = TritonVmProofJobOptions::default_with_network(network);

        // The first proposal, on an empty mempool, leaves the composer's
        // work behind.
        let (first, _) = compose_block_helper(
            genesis_block.clone(),
            alice.clone(),
            now,
            job_options.clone(),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            first
                .is_valid(&genesis_block, now + Timestamp::seconds(2), network)
                .await
        );
        assert!(first.body().transaction_kernel.inputs.is_empty());
        let first_work = alice
            .lock_guard()
            .await
            .mining_state
            .composer_work
            .clone()
            .unwrap();
        assert_eq!(genesis_block.hash(), first_work.predecessor);

        // Nothing pays to extend it, so no new proposal is composed.
        assert!(compose_block_helper(
            genesis_block.clone(),
            alice.clone(),
            now,
            job_options.clone()
        )
        .await
        .unwrap()
        .is_none());

        // A transaction paying above the leaf price arrives. It is not
        // worth a new proposal while the recomposition fee is above its fee.
        let tx_from_alice = make_transaction(NativeCurrencyAmount::coins(4), &alice, now).await;
        assert!(tx_from_alice.kernel.fee > cli.min_fee_per_swbf_leaf);
        alice
            .lock_guard_mut()
            .await
            .mempool_insert(tx_from_alice.clone(), UpgradePriority::Critical)
            .await;
        let mut demanding = cli.clone();
        demanding.min_fee_per_recomposition =
            tx_from_alice.kernel.fee + NativeCurrencyAmount::from_nau(1);
        alice.set_cli(demanding).await;
        assert!(compose_block_helper(
            genesis_block.clone(),
            alice.clone(),
            now,
            job_options.clone()
        )
        .await
        .unwrap()
        .is_none());
        alice.set_cli(cli).await;

        let (mut second, _) =
            compose_block_helper(genesis_block.clone(), alice.clone(), now, job_options)
                .await
                .unwrap()
                .unwrap();
        assert!(
            second
                .is_valid(&genesis_block, now + Timestamp::seconds(2), network)
                .await
        );
        let block_kernel = &second.body().transaction_kernel;
        assert_eq!(tx_from_alice.kernel.inputs.len(), block_kernel.inputs.len());
        assert!(tx_from_alice.kernel.inputs.iter().all(|input| block_kernel
            .inputs
            .iter()
            .any(|x| x.absolute_indices == input.absolute_indices)));
        assert!(tx_from_alice
            .kernel
            .outputs
            .iter()
            .all(|output| block_kernel.outputs.contains(output)));

        // The second proposal built on the first's work: the same claim of
        // knowing the mutator set, and the SWBF update tree extended by one
        // leaf at the leaf height rather than proven anew.
        let second_work = alice
            .lock_guard()
            .await
            .mining_state
            .composer_work
            .clone()
            .unwrap();
        assert_eq!(
            first_work.proofs.knows_mutator_set,
            second_work.proofs.knows_mutator_set
        );
        let (first_root, second_root) = (
            &first_work.proofs.swbf_update.0,
            &second_work.proofs.swbf_update.0,
        );
        assert_eq!(first_root.input, second_root.input);
        assert_eq!(
            first_root.output[0].value() + (1 << CorrectSwbfUpdate::LEAF_LOG2_PADDED_HEIGHT),
            second_root.output[0].value(),
            "padded rows, the output's first word"
        );
        assert_eq!(
            Some(second_root),
            second.appendix().find(
                BlockAppendix::consensus_claims(
                    second.body(),
                    second.header().height,
                    genesis_block.hash(),
                    &genesis_block.mutator_set_accumulator_after().unwrap(),
                    network,
                )
                .last()
                .unwrap()
            )
        );
        assert_eq!(*block_kernel, *second_work.block_transaction.kernel());

        // Ensure composer work is cleared when a new tip is set, as it cannot
        // be used again.
        guess_for_tests(&mut second, &alice).await;
        alice.set_new_tip(second).await.unwrap();
        assert!(alice
            .lock_guard()
            .await
            .mining_state
            .composer_work
            .is_none());
    }

    #[apply(shared_tokio_runtime)]
    async fn composing_on_a_block_that_is_not_the_tip_yields_no_proposal() {
        let network = Network::Testnet(42);
        let alice = mock_genesis_global_state(
            2,
            WalletEntropy::devnet_wallet(),
            cli_args::Args::default_with_network(network),
        )
        .await;
        let genesis_block = Block::genesis(network);
        let now = genesis_block.header().timestamp + Timestamp::months(7);
        let job_options = TritonVmProofJobOptions::default_with_network(network);

        // Compose on a block that differs from the tip in its hash only, as
        // the block transaction is then the one built on the tip.
        let mut not_the_tip = genesis_block.clone();
        not_the_tip.set_header_version(BFieldElement::new(1));
        assert_ne!(genesis_block.hash(), not_the_tip.hash());
        assert_eq!(
            genesis_block.mutator_set_accumulator_after().unwrap(),
            not_the_tip.mutator_set_accumulator_after().unwrap()
        );

        let proposal = compose_block_helper(not_the_tip, alice, now, job_options)
            .await
            .unwrap();
        assert!(proposal.is_none());
    }

    /// The composer uses the coinbase transaction an RPC caller set if the
    /// consensus rules allow coinbase inputs and the transaction fits the
    /// block, and builds its own coinbase transaction otherwise.
    #[apply(shared_tokio_runtime)]
    async fn composer_uses_caller_coinbase_tx_if_and_only_if_it_fits() {
        /// A genesis state whose mining state holds a coinbase transaction
        /// for block 1, timestamped `caller_tx_timestamp`, paying an address
        /// outside the wallet.
        async fn state_with_caller_tx(
            network: Network,
            caller_tx_timestamp: Timestamp,
        ) -> (GlobalStateLock, PrimitiveWitness) {
            let cli = cli_args::Args::default_with_network(network);
            let mut state = mock_genesis_global_state(2, WalletEntropy::devnet_wallet(), cli).await;

            let mut rng = rand::rng();
            let caller_address = GenerationReceivingAddress::derive_from_seed(rng.random());
            let caller_parameters = ComposerParameters::new(
                CoinbaseDistribution::solo(caller_address.into()),
                rng.random(),
                None,
                0.5,
                FeeNotificationPolicy::OnChainGeneration,
            );
            let (_, details) = prepare_coinbase_transaction_stateless(
                &Block::genesis(network),
                caller_parameters,
                caller_tx_timestamp,
                network,
            );
            let witness = details.primitive_witness();
            state
                .lock_guard_mut()
                .await
                .mining_state
                .set_coinbase_tx(Some(
                    ValidCoinbaseTx::try_new(witness.clone()).await.unwrap(),
                ));

            (state, witness)
        }

        let network = Network::RegTest;
        let genesis_block = Block::genesis(network);
        let genesis_timestamp = genesis_block.header().timestamp;
        let now = genesis_timestamp + Timestamp::hours(2);
        let in_time = genesis_timestamp + Timestamp::hours(1);

        let (state, witness) = state_with_caller_tx(network, in_time).await;
        let (block, _) = mock_compose_block(genesis_block.clone(), state, now).await;
        assert!(block.is_valid(&genesis_block, now, network).await);
        let block_kernel = &block.body().transaction_kernel;
        assert_eq!(witness.kernel.coinbase, block_kernel.coinbase);
        assert!(witness
            .kernel
            .outputs
            .iter()
            .all(|o| block_kernel.outputs.contains(o)));

        // Timestamped no later than its predecessor, the transaction does
        // not fit, so the composer builds its own coinbase transaction.
        let (early_state, early_witness) = state_with_caller_tx(network, genesis_timestamp).await;
        let (early_block, _) = mock_compose_block(genesis_block.clone(), early_state, now).await;
        assert!(early_block.is_valid(&genesis_block, now, network).await);
        let early_block_kernel = &early_block.body().transaction_kernel;
        assert!(early_block_kernel.coinbase.is_some());
        assert!(!early_witness
            .kernel
            .outputs
            .iter()
            .any(|o| early_block_kernel.outputs.contains(o)));

        // Timestamped later than the block's own validation allows, the
        // transaction does not fit, but one timestamped within that limit
        // does, and the block takes its timestamp.
        let too_late = Timestamp::now() + FUTUREDATING_LIMIT + Timestamp::minutes(1);
        let (late_state, _) = state_with_caller_tx(network, too_late).await;
        assert!(caller_coinbase_tx(&genesis_block, &late_state)
            .await
            .is_none());
        let soon = Timestamp::now() + Timestamp::seconds(30);
        let (soon_state, _) = state_with_caller_tx(network, soon).await;
        let (soon_block, _) = mock_compose_block(genesis_block.clone(), soon_state, now).await;
        assert_eq!(soon, soon_block.header().timestamp);
        assert!(
            soon_block
                .is_valid(&genesis_block, Timestamp::now(), network)
                .await
        );

        // The consensus rules of other networks forbid coinbase inputs.
        let main_genesis_block = Block::genesis(Network::Main);
        let in_time_on_main = main_genesis_block.header().timestamp + Timestamp::hours(1);
        let (main_state, _) = state_with_caller_tx(Network::Main, in_time_on_main).await;
        assert!(caller_coinbase_tx(&main_genesis_block, &main_state)
            .await
            .is_none());
    }

    /// A transaction is merged if and only if its timestamp lies within 12
    /// hours of the latest timestamp among the coinbase transaction and the
    /// transactions merged before it, and the order is kept.
    #[test]
    fn only_transactions_the_merge_proof_accepts_are_merged() {
        use neptune_consensus::transaction::test_helpers::make_mock_transaction_with_mutator_set_hash_timestamp_and_proof_size;

        let tx = |timestamp| {
            make_mock_transaction_with_mutator_set_hash_timestamp_and_proof_size(
                vec![],
                vec![],
                Digest::default(),
                timestamp,
                0,
            )
        };
        let coinbase = Timestamp::days(1000);
        let twelve_hours = Timestamp::hours(12);
        let one_ms = Timestamp::millis(1);

        let at_the_bound = tx(coinbase - twelve_hours);
        let past_the_bound = tx(coinbase - twelve_hours - one_ms);
        let later = tx(coinbase + Timestamp::hours(11));
        let near_the_coinbase_but_far_from_later = tx(coinbase - Timestamp::hours(2));
        let near_later = tx(coinbase + Timestamp::hours(20));

        let merged = mergeable_with_coinbase(
            coinbase,
            vec![
                at_the_bound.clone(),
                past_the_bound,
                later.clone(),
                near_the_coinbase_but_far_from_later,
                near_later.clone(),
            ],
        );
        assert_eq!(vec![at_the_bound, later, near_later], merged);
    }

    /// A coinbase transaction an RPC caller set that does not fit the block
    /// is unset, and the composer waits for the caller to set one that does.
    /// It uses a transaction set within the wait, and composes without one
    /// if none is.
    #[apply(shared_tokio_runtime)]
    async fn composer_replaces_a_caller_coinbase_tx_that_does_not_fit() {
        let network = Network::RegTest;
        let genesis_block = Block::genesis(network);
        let genesis_timestamp = genesis_block.header().timestamp;
        let now = genesis_timestamp + Timestamp::hours(2);

        /// A coinbase transaction for block 1, timestamped `timestamp`, paying
        /// an address outside the wallet.
        fn caller_tx(genesis_block: &Block, timestamp: Timestamp) -> PrimitiveWitness {
            let mut rng = rand::rng();
            let caller_address = GenerationReceivingAddress::derive_from_seed(rng.random());
            let caller_parameters = ComposerParameters::new(
                CoinbaseDistribution::solo(caller_address.into()),
                rng.random(),
                None,
                0.5,
                FeeNotificationPolicy::OnChainGeneration,
            );
            let (_, details) = prepare_coinbase_transaction_stateless(
                genesis_block,
                caller_parameters,
                timestamp,
                Network::RegTest,
            );
            details.primitive_witness()
        }

        /// Compose block 1 on a state holding `stale`, while a caller sets
        /// `fresh`, if any, a fifth of the wait after composition begins.
        async fn compose(
            genesis_block: &Block,
            now: Timestamp,
            stale: PrimitiveWitness,
            fresh: Option<PrimitiveWitness>,
        ) -> (Block, GlobalStateLock) {
            let cli = cli_args::Args::default_with_network(Network::RegTest);
            let mut state = mock_genesis_global_state(2, WalletEntropy::devnet_wallet(), cli).await;
            state
                .lock_guard_mut()
                .await
                .mining_state
                .set_coinbase_tx(Some(ValidCoinbaseTx::try_new(stale).await.unwrap()));

            let (sender, receiver) = oneshot::channel();
            let (_cancel_compose_tx, cancel_compose_rx) = tokio::sync::watch::channel(());
            let composer = tokio::spawn(compose_block(
                genesis_block.clone(),
                state.clone(),
                sender,
                cancel_compose_rx,
                now,
            ));
            if let Some(fresh) = fresh {
                sleep(CALLER_COINBASE_TX_WAIT / 5).await;
                state
                    .lock_guard_mut()
                    .await
                    .mining_state
                    .set_coinbase_tx(Some(ValidCoinbaseTx::try_new(fresh).await.unwrap()));
            }
            composer.await.unwrap().unwrap();

            (receiver.await.unwrap().unwrap().0, state)
        }

        // Timestamped no later than its predecessor, a transaction does not
        // fit.
        let stale = caller_tx(&genesis_block, genesis_timestamp);
        let fresh = caller_tx(&genesis_block, genesis_timestamp + Timestamp::hours(1));

        let (block, _) = compose(&genesis_block, now, stale.clone(), Some(fresh.clone())).await;
        assert!(block.is_valid(&genesis_block, now, network).await);
        let block_kernel = &block.body().transaction_kernel;
        assert!(fresh
            .kernel
            .outputs
            .iter()
            .all(|o| block_kernel.outputs.contains(o)));

        let (unanswered_block, state) = compose(&genesis_block, now, stale.clone(), None).await;
        assert!(
            unanswered_block
                .is_valid(&genesis_block, now, network)
                .await
        );
        let unanswered_kernel = &unanswered_block.body().transaction_kernel;
        assert!(!stale
            .kernel
            .outputs
            .iter()
            .any(|o| unanswered_kernel.outputs.contains(o)));
        assert!(state
            .lock_guard()
            .await
            .mining_state
            .coinbase_tx()
            .is_none());
    }

    /// The composer ignores a caller's coinbase transaction that claims more
    /// than the block subsidy, or was built against another mutator set,
    /// however valid it is otherwise, and composes a valid block of its own
    /// instead. One that pays a negative fee does not validate, so it cannot
    /// be set.
    #[apply(shared_tokio_runtime)]
    async fn composer_ignores_a_caller_coinbase_tx_that_breaks_the_blocks_rules() {
        use neptune_mutator_set::mutator_set_accumulator::MutatorSetAccumulator;
        use num_traits::CheckedSub;

        let network = Network::RegTest;
        let genesis_block = Block::genesis(network);
        let in_time = genesis_block.header().timestamp + Timestamp::hours(1);
        let now = genesis_block.header().timestamp + Timestamp::hours(2);
        let excess = NativeCurrencyAmount::from_nau(1);

        let mut rng = rand::rng();
        let caller_address = GenerationReceivingAddress::derive_from_seed(rng.random());
        let caller_parameters = ComposerParameters::new(
            CoinbaseDistribution::solo(caller_address.into()),
            rng.random(),
            None,
            0.5,
            FeeNotificationPolicy::OnChainGeneration,
        );
        let (_, valid) = prepare_coinbase_transaction_stateless(
            &genesis_block,
            caller_parameters,
            in_time,
            network,
        );
        let subsidy = valid.coinbase.unwrap();

        let mut too_rich = valid.clone();
        too_rich.coinbase = Some(subsidy + excess);
        too_rich.fee += excess;
        assert!(too_rich.validate().await.is_ok());

        let mut elsewhere = valid.clone();
        elsewhere.mutator_set_accumulator = MutatorSetAccumulator::default();
        assert!(elsewhere.validate().await.is_ok());

        // The outputs stay; the coinbase shrinks by what the guesser had,
        // and by `excess` more, which the fee then takes back. The native
        // currency's type script forbids a negative fee beside a coinbase, so
        // such a transaction cannot even be set.
        let mut negative_fee = valid.clone();
        negative_fee.coinbase = Some(subsidy.checked_sub(&(valid.fee + excess)).unwrap());
        negative_fee.fee = -excess;
        assert!(ValidCoinbaseTx::try_new(negative_fee.primitive_witness())
            .await
            .is_err());

        for (case, details) in [
            ("more than the subsidy", too_rich),
            ("another mutator set", elsewhere),
        ] {
            let cli = cli_args::Args::default_with_network(network);
            let mut state = mock_genesis_global_state(2, WalletEntropy::devnet_wallet(), cli).await;
            let witness = details.primitive_witness();
            state
                .lock_guard_mut()
                .await
                .mining_state
                .set_coinbase_tx(Some(
                    ValidCoinbaseTx::try_new(witness.clone()).await.unwrap(),
                ));

            let (block, _) = mock_compose_block(genesis_block.clone(), state, now).await;
            assert!(block.is_valid(&genesis_block, now, network).await, "{case}");
            let block_kernel = &block.body().transaction_kernel;
            assert!(
                !witness
                    .kernel
                    .outputs
                    .iter()
                    .any(|o| block_kernel.outputs.contains(o)),
                "{case}"
            );
        }
    }

    #[apply(shared_tokio_runtime)]
    async fn block_proposal_with_custom_coinbase_distribution_is_valid() {
        let network = Network::Testnet(42);
        let cli = cli_args::Args {
            network,
            tx_proving_capability: Some(TxProvingCapability::SingleProof),
            ..Default::default()
        };
        let mut alice = mock_genesis_global_state(2, WalletEntropy::devnet_wallet(), cli).await;
        let address: ReceivingAddress = alice
            .lock_guard()
            .await
            .wallet_state
            .wallet_entropy
            .composer_fee_key()
            .to_address()
            .into();
        let coinbase_distribution = vec![
            CoinbaseOutput::timelocked(address.clone(), 400),
            CoinbaseOutput::liquid(address.clone(), 300),
            CoinbaseOutput::liquid(address.clone(), 200),
            CoinbaseOutput::timelocked(address.clone(), 100),
        ];
        let coinbase_distribution = CoinbaseDistribution::try_new(coinbase_distribution).unwrap();

        alice
            .lock_guard_mut()
            .await
            .mining_state
            .set_coinbase_distribution(coinbase_distribution);

        let (sender_1, receiver_1) = oneshot::channel();
        let (_cancel_compose_tx, cancel_compose_rx) = tokio::sync::watch::channel(());
        let genesis_block = Block::genesis(network);
        let block1_timestamp = genesis_block.header().timestamp + Timestamp::hours(2);
        compose_block(
            genesis_block.clone(),
            alice.clone(),
            sender_1,
            cancel_compose_rx.clone(),
            block1_timestamp,
        )
        .await
        .unwrap();

        let (block_1, _) = receiver_1.await.unwrap().unwrap();
        assert!(
            block_1
                .is_valid(&genesis_block, block1_timestamp, network)
                .await
        );
    }

    /// This test mines a single block at height 1 on the main network
    /// and then validates it with `Block::is_valid()` and
    /// `Block::has_proof_of_work()`.
    ///
    /// This is a regression test for issue #131.
    /// https://github.com/Neptune-Crypto/neptune-core/issues/131
    ///
    /// The cause of the failure was that `mine_block_worker()` was comparing
    /// hash(block_header) against difficulty threshold while
    /// `Block::has_proof_of_work` uses hash(block) instead.
    ///
    /// The fix was to modify `mine_block_worker()` so that it also
    /// uses hash(block) and subsequently the test passes (unmodified).
    ///
    /// This test is present and fails in commit
    /// b093631fd0d479e6c2cc252b08f18d920a1ec2e5 which is prior to the fix.
    #[traced_test]
    #[apply(shared_tokio_runtime)]
    async fn mined_block_has_proof_of_work() {
        let network = Network::Testnet(42);
        let cli_args = cli_args::Args {
            guesser_fraction: 0.0,
            network,
            ..Default::default()
        };
        let global_state_lock =
            mock_genesis_global_state(2, WalletEntropy::devnet_wallet(), cli_args).await;
        let tip_block_orig = Block::genesis(network);
        let launch_date = tip_block_orig.header().timestamp;
        let (worker_task_tx, worker_task_rx) = oneshot::channel::<NewBlockFound>();

        let (transaction, _composer_utxo_info) = make_coinbase_transaction_from_state_lock(
            &tip_block_orig,
            &global_state_lock,
            launch_date,
            global_state_lock
                .cli()
                .proof_job_options_primitive_witness(),
        )
        .await
        .unwrap();

        let (guesser_address, _) = global_state_lock
            .lock_guard()
            .await
            .mining_rewards_address();
        let transaction = BlockTransaction::upgrade(transaction);
        let block = Block::block_template_invalid_proof(
            &tip_block_orig,
            transaction,
            launch_date,
            None,
            network,
        );

        let num_guesser_threads = None;

        guess_worker(
            network,
            block,
            tip_block_orig.header().to_owned(),
            worker_task_tx,
            GuessingConfiguration {
                num_guesser_threads,
                address: guesser_address,
                override_rng_seed: None,
                override_timestamp: None,
                override_version: None,
                guess_rate: Arc::default(),
            },
            None,
        );

        let mined_block_info = worker_task_rx.await.unwrap();

        assert!(mined_block_info
            .block
            .has_proof_of_work(network, tip_block_orig.header()));
    }

    /// This test mines a single block at height 1 on the main network
    /// and then validates that the header timestamp has changed and
    /// that it is within the 100 seconds (from now).
    ///
    /// This is a regression test for issue #149.
    /// https://github.com/Neptune-Crypto/neptune-core/issues/149
    ///
    /// note: this test fails in 318b7a20baf11a7a99f249660f1f70484c586012
    ///       and should always pass in later commits.
    #[traced_test]
    #[apply(shared_tokio_runtime)]
    async fn block_timestamp_represents_time_guessing_started() -> Result<()> {
        let network = Network::Testnet(42);
        let cli_args = cli_args::Args {
            guesser_fraction: 0.0,
            network,
            ..Default::default()
        };
        let global_state_lock =
            mock_genesis_global_state(2, WalletEntropy::devnet_wallet(), cli_args).await;
        let (worker_task_tx, worker_task_rx) = oneshot::channel::<NewBlockFound>();

        let tip_block_orig = global_state_lock.lock_guard().await.chain.tip().clone();

        let now = tip_block_orig.header().timestamp + Timestamp::minutes(10);

        // pretend/simulate that it takes at least 10 seconds to mine the block.
        let ten_seconds_ago = now - Timestamp::seconds(10);

        let (transaction, _composer_utxo_info) = make_coinbase_transaction_from_state_lock(
            &tip_block_orig,
            &global_state_lock,
            ten_seconds_ago,
            global_state_lock
                .cli()
                .proof_job_options_primitive_witness(),
        )
        .await
        .unwrap();

        let mut rng = StdRng::seed_from_u64(0);
        let guesser_key = GenerationSpendingKey::derive_from_seed(rng.random());

        let transaction = BlockTransaction::upgrade(transaction);
        let template = Block::block_template_invalid_proof(
            &tip_block_orig,
            transaction,
            ten_seconds_ago,
            None,
            network,
        );

        // sanity check that our initial state is correct.
        let initial_header_timestamp = template.header().timestamp;
        assert_eq!(ten_seconds_ago, initial_header_timestamp);

        let num_guesser_threads = None;

        guess_worker(
            network,
            template,
            tip_block_orig.header().to_owned(),
            worker_task_tx,
            GuessingConfiguration {
                num_guesser_threads,
                address: guesser_key.to_address().into(),
                override_rng_seed: None,
                override_timestamp: None,
                override_version: None,
                guess_rate: Arc::default(),
            },
            None,
        );

        let mined_block_info = worker_task_rx.await.unwrap();

        let block_timestamp = mined_block_info.block.kernel.header.timestamp;

        // Mining updates the timestamp. So block timestamp will be >= to what
        // was set in the block template, and <= current time.
        assert!(block_timestamp >= initial_header_timestamp);
        assert!(block_timestamp <= Timestamp::now());

        // verify timestamp is within the last 100 seconds (allows for some CI slack).
        assert!(Timestamp::now() - block_timestamp < Timestamp::seconds(100));

        Ok(())
    }

    /// Test the difficulty adjustment algorithm.
    ///
    /// Specifically, verify that the observed concrete block interval when mining
    /// tracks the target block interval, assuming:
    ///  - No time is spent proving
    ///  - Constant mining power
    ///  - Mining power exceeds lower bound (hashing once every target interval).
    ///
    /// Note that the second assumption is broken when running the entire test suite.
    /// So if this test fails when all others pass, it is not necessarily a cause
    /// for worry.
    ///
    /// We mine ten blocks with a target block interval of 1 second, so all
    /// blocks should be mined in approx 10 seconds.
    ///
    /// We set a test time limit of 3x the expected time, ie 30 seconds, and
    /// panic if mining all blocks takes longer than that.
    ///
    /// We also assert upper and lower bounds for variance from the expected 10
    /// seconds.  The variance limit is 1.3, so the upper bound is 13 seconds
    /// and the lower bound is 7692ms.
    ///
    /// We ignore the first 2 blocks after genesis because they are typically
    /// mined very fast.
    ///
    /// This serves as a regression test for issue #154.
    /// https://github.com/Neptune-Crypto/neptune-core/issues/154
    async fn mine_m_blocks_in_n_seconds<const NUM_BLOCKS: usize, const NUM_SECONDS: usize>(
    ) -> Result<()> {
        let network = Network::RegTest;
        let global_state_lock = mock_genesis_global_state(
            2,
            WalletEntropy::devnet_wallet(),
            cli_args::Args::default_with_network(network),
        )
        .await;

        let mut prev_light_state = global_state_lock
            .lock_guard()
            .await
            .chain
            .light_state_clone();

        // adjust these to simulate longer mining runs, possibly
        // with shorter or longer target intervals.
        // expected_duration = num_blocks * target_block_interval
        let target_block_interval =
            Timestamp::millis((1000.0 * (NUM_SECONDS as f64) / (NUM_BLOCKS as f64)).round() as u64);
        println!(
            "target block interval: {} ms",
            target_block_interval.0.value()
        );

        // set initial difficulty in accordance with own hash rate
        let num_guesser_threads = None;
        let num_outputs = 0;
        let proof_size = 0;
        let hash_rate =
            estimate_own_hash_rate(target_block_interval, num_outputs, proof_size).await;
        println!("estimating hash rate at {} per millisecond", hash_rate);
        let prepare_time = estimate_block_preparation_time_invalid_proof().await;
        println!("estimating block preparation time at {prepare_time} ms");
        if 1.5 * prepare_time > target_block_interval.0.value() as f64 {
            println!(
                "Cannot perform meaningful test! Block preparation time \
            too large for target block interval."
            );
            return Ok(());
        }

        let guessing_time = (target_block_interval.to_millis() as f64) - prepare_time;
        let initial_difficulty = BigUint::from((hash_rate * guessing_time) as u128);
        println!("initial difficulty: {}", initial_difficulty);

        let prev_timestamp = prev_light_state.tip().header().timestamp;
        prev_light_state.tip_mut().set_difficulty_related_fields(
            prev_timestamp,
            Difficulty::from_biguint(initial_difficulty).unwrap(),
            None,
        );
        let prev_block = prev_light_state.tip();

        let expected_duration = target_block_interval * NUM_BLOCKS;
        let stddev = (guessing_time.pow(2.0_f64) / (NUM_BLOCKS as f64)).sqrt();
        let allowed_standard_deviations = 4;
        let min_duration = (expected_duration.0.value() as f64)
            - f64::from(allowed_standard_deviations) * stddev * (NUM_BLOCKS as f64);
        let max_duration = (expected_duration.0.value() as f64)
            + f64::from(allowed_standard_deviations) * stddev * (NUM_BLOCKS as f64);
        let max_test_time = expected_duration * 3;

        // we ignore the first 2 blocks after genesis because they are
        // typically mined very fast.
        let ignore_first_n_blocks = 2;

        let mut durations = Vec::with_capacity(NUM_BLOCKS);
        let mut start_instant = std::time::SystemTime::now();

        let mut rng = StdRng::seed_from_u64(1);

        for i in 0..NUM_BLOCKS + ignore_first_n_blocks {
            if i <= ignore_first_n_blocks {
                start_instant = std::time::SystemTime::now();
            }

            let start_time = Timestamp::now();
            let start_st = std::time::SystemTime::now();

            let transaction = make_mock_transaction_with_mutator_set_hash(
                vec![],
                vec![],
                prev_block.mutator_set_accumulator_after().unwrap().hash(),
            );

            let guesser_key = GenerationSpendingKey::derive_from_seed(rng.random());

            let transaction = BlockTransaction::upgrade(transaction);
            let block = Block::block_template_invalid_proof(
                prev_block,
                transaction,
                start_time,
                Some(target_block_interval),
                network,
            );

            let (worker_task_tx, worker_task_rx) = oneshot::channel::<NewBlockFound>();
            let height = block.header().height;

            guess_worker(
                network,
                block,
                *prev_block.header(),
                worker_task_tx,
                GuessingConfiguration {
                    num_guesser_threads,
                    address: guesser_key.to_address().into(),
                    override_rng_seed: None,
                    override_timestamp: None,
                    override_version: None,
                    guess_rate: Arc::default(),
                },
                Some(target_block_interval),
            );

            let mined_block_info = worker_task_rx.await.unwrap();

            // note: this assertion often fails prior to fix for #154.
            assert!(mined_block_info
                .block
                .has_proof_of_work(network, prev_block.header()));

            let prev_block_mined = *mined_block_info.block;

            let block_time = start_st.elapsed()?.as_millis();
            println!(
                "Found block {height} in {block_time} milliseconds; \
                difficulty was {}; total time elapsed so far: {} ms",
                BigUint::from(prev_block_mined.header().difficulty),
                start_instant.elapsed()?.as_millis()
            );
            if i > ignore_first_n_blocks {
                durations.push(block_time as f64);
            }

            let elapsed = start_instant.elapsed()?.as_millis();
            assert!(
                elapsed <= max_test_time.0.value().into(),
                "test time limit exceeded. \
                 expected_duration: {expected_duration}, limit: {max_test_time}, actual: {elapsed}"
            );
        }

        let actual_duration = start_instant.elapsed()?.as_millis() as u64;

        println!(
            "actual duration: {actual_duration}\n\
        expected duration: {expected_duration}\n\
        min_duration: {min_duration}\n\
        max_duration: {max_duration}\n\
        allowed deviation: {allowed_standard_deviations}"
        );
        println!(
            "average block time: {} whereas target: {}",
            durations.into_iter().sum::<f64>() / (NUM_BLOCKS as f64),
            target_block_interval
        );

        assert!((actual_duration as f64) > min_duration);
        assert!((actual_duration as f64) < max_duration);

        Ok(())
    }

    #[traced_test]
    #[apply(shared_tokio_runtime)]
    async fn mine_20_blocks_in_40_seconds() -> Result<()> {
        mine_m_blocks_in_n_seconds::<20, 40>().await.unwrap();
        Ok(())
    }

    #[traced_test]
    #[apply(shared_tokio_runtime)]
    async fn hash_rate_independent_of_tx_size() {
        let network = Network::Main;

        // Allow some slack since this test may be running in highly parallel
        // and dynamic environments.
        let hash_rate_empty_tx =
            estimate_own_hash_rate(network.target_block_interval(), 0, 0).await;
        println!("hash_rate_empty_tx: {hash_rate_empty_tx}");

        let hash_rate_big_tx =
            estimate_own_hash_rate(network.target_block_interval(), 10000, 10000).await;
        println!("hash_rate_big_tx: {hash_rate_big_tx}");

        assert!(
            hash_rate_empty_tx * 1.7 > hash_rate_big_tx
                && hash_rate_empty_tx * 0.3 < hash_rate_big_tx,
            "Hash rate for big and small block must be within 70 %"
        );
    }

    #[traced_test]
    #[apply(shared_tokio_runtime)]
    async fn solo_coinbase_transaction_has_one_timelocked_and_one_liquid_output() {
        for notification_policy in [
            FeeNotificationPolicy::OffChain,
            FeeNotificationPolicy::OnChainGeneration,
            FeeNotificationPolicy::OnChainSymmetric,
        ] {
            let network = Network::Main;
            let cli_args = cli_args::Args {
                guesser_fraction: 0.0,
                fee_notification: notification_policy,
                network,
                ..Default::default()
            };
            let global_state_lock =
                mock_genesis_global_state(2, WalletEntropy::devnet_wallet(), cli_args).await;
            let genesis_block = Block::genesis(network);
            let launch_date = genesis_block.header().timestamp;

            let (transaction, coinbase_utxo_info) = make_coinbase_transaction_from_state_lock(
                &genesis_block,
                &global_state_lock,
                launch_date,
                global_state_lock
                    .cli()
                    .proof_job_options_primitive_witness(),
            )
            .await
            .unwrap();

            let expected_number_of_expected_utxos = match notification_policy {
                FeeNotificationPolicy::OffChain => 2,
                FeeNotificationPolicy::OnChainSymmetric
                | FeeNotificationPolicy::OnChainGeneration => 0,
            };
            assert_eq!(
                2,
                transaction.kernel.outputs.len(),
                "Expected two outputs in coinbase tx"
            );
            assert_eq!(
                expected_number_of_expected_utxos,
                coinbase_utxo_info.len(),
                "Expected {expected_number_of_expected_utxos} expected UTXOs for composer."
            );

            if notification_policy == FeeNotificationPolicy::OffChain {
                assert!(
                    coinbase_utxo_info
                        .iter()
                        .filter(|x| x.utxo.release_date().is_some())
                        .count()
                        .is_one(),
                    "Expected one timelocked coinbase UTXO"
                );
                assert!(
                    coinbase_utxo_info
                        .iter()
                        .filter(|x| x.utxo.release_date().is_none())
                        .count()
                        .is_one(),
                    "Expected one liquid coinbase UTXO"
                );
            } else {
                let announced_outputs = global_state_lock
                    .lock_guard()
                    .await
                    .wallet_state
                    .scan_for_utxos_announced_to_known_keys(&transaction.kernel)
                    .collect_vec();
                assert_eq!(2, announced_outputs.len());
                assert_eq!(
                    1,
                    announced_outputs
                        .iter()
                        .filter(|x| x.utxo.release_date().is_some())
                        .count()
                );
                assert_eq!(
                    1,
                    announced_outputs
                        .iter()
                        .filter(|x| x.utxo.release_date().is_none())
                        .count()
                );
            }
        }
    }

    #[test]
    fn composer_outputs_has_length_zero_if_guesser_fraction_is_1() {
        let mut rng = rand::rng();
        let address = SymmetricKey::from_seed(rng.random());
        let coinbase_distribution = CoinbaseDistribution::solo(address.into());
        let composer_parameters = ComposerParameters::new(
            coinbase_distribution,
            rng.random(),
            None,
            1.0,
            FeeNotificationPolicy::OffChain,
        );

        let composer_outputs =
            composer_parameters.tx_outputs(NativeCurrencyAmount::coins(1), Timestamp::now());
        assert!(composer_outputs.is_empty());
    }

    #[test]
    fn composer_outputs_has_length_two_if_guesser_fraction_is_between_0_and_1() {
        let mut rng = rand::rng();
        let address = SymmetricKey::from_seed(rng.random());
        let coinbase_distribution = CoinbaseDistribution::solo(address.into());
        let guesser_fraction = rng.random_range(0f64..=0.99999f64);
        let composer_parameters = ComposerParameters::new(
            coinbase_distribution,
            rng.random(),
            None,
            guesser_fraction,
            FeeNotificationPolicy::OffChain,
        );
        let composer_outputs =
            composer_parameters.tx_outputs(NativeCurrencyAmount::coins(1), Timestamp::now());
        assert_eq!(2, composer_outputs.len());
    }

    #[test]
    fn composer_outputs_respect_manually_set_coinbase_distribution() {
        let mut rng = rand::rng();
        let address = GenerationReceivingAddress::derive_from_seed(rng.random());
        let coinbase_distribution = vec![
            CoinbaseOutput::timelocked(address.into(), 500),
            CoinbaseOutput::liquid(address.into(), 251),
            CoinbaseOutput::liquid(address.into(), 249),
        ];
        let coinbase_distribution = CoinbaseDistribution::try_new(coinbase_distribution).unwrap();
        let guesser_fraction = rng.random_range(0f64..=0.99999f64);
        let composer_parameters = ComposerParameters::new(
            coinbase_distribution,
            rng.random(),
            None,
            guesser_fraction,
            FeeNotificationPolicy::OnChainGeneration,
        );
        let composer_outputs =
            composer_parameters.tx_outputs(NativeCurrencyAmount::coins(1), Timestamp::now());
        assert_eq!(3, composer_outputs.len());
    }

    #[traced_test]
    #[tokio::test]
    async fn coinbase_tx_has_two_outputs_or_zero_outputs() {
        for guesser_fraction in [0.6, 1.0] {
            for notification_policy in [
                FeeNotificationPolicy::OffChain,
                FeeNotificationPolicy::OnChainGeneration,
                FeeNotificationPolicy::OnChainSymmetric,
            ] {
                let network = Network::Main;
                let cli_args = cli_args::Args {
                    guesser_fraction,
                    fee_notification: notification_policy,
                    network,
                    ..Default::default()
                };
                let global_state_lock =
                    mock_genesis_global_state(2, WalletEntropy::devnet_wallet(), cli_args.clone())
                        .await;
                let genesis_block = Block::genesis(cli_args.network);
                let launch_date = genesis_block.header().timestamp;

                let (transaction, expected_utxos) = make_coinbase_transaction_from_state_lock(
                    &genesis_block,
                    &global_state_lock,
                    launch_date,
                    global_state_lock
                        .cli()
                        .proof_job_options_primitive_witness(),
                )
                .await
                .unwrap();

                // Verify zero outputs if guesser gets it all, otherwise two outputs.
                let num_expected_outputs = if guesser_fraction == 1.0 { 0 } else { 2 };
                assert_eq!(num_expected_outputs, transaction.kernel.outputs.len());

                // Verify that the public notifications/expected UTXOs match
                if notification_policy == FeeNotificationPolicy::OffChain {
                    assert_eq!(num_expected_outputs, expected_utxos.len());
                    assert!(transaction.kernel.announcements.is_empty());
                } else {
                    assert!(expected_utxos.is_empty());
                    assert_eq!(num_expected_outputs, transaction.kernel.announcements.len());
                }
            }
        }
    }

    // tests that a job cancel message cancels composing and results in JobCancelled error
    //
    // This test spawns a task that executes create_block_transaction_from()
    // and then sends a job cancellation message to that task.
    //
    // It verifies that the task ends and the result is a JobCancelled error.
    #[traced_test]
    #[apply(shared_tokio_runtime)]
    async fn job_cancel_msg_cancels_composing() -> anyhow::Result<()> {
        let network = Network::Testnet(42);
        let cli_args = cli_args::Args {
            compose: true,
            network,
            tx_proving_capability: Some(TxProvingCapability::SingleProof),
            ..Default::default()
        };
        let global_state_lock =
            mock_genesis_global_state(2, WalletEntropy::devnet_wallet(), cli_args.clone()).await;

        let (cancel_job_tx, cancel_job_rx) = tokio::sync::watch::channel(());

        let compose_task = async move {
            let genesis_block = Block::genesis(network);
            let gsl = global_state_lock.clone();
            let cli = &cli_args;
            let mut job_options: TritonVmProofJobOptions = cli.into();
            job_options.cancel_job_rx = Some(cancel_job_rx);
            create_block_transaction_from(
                &genesis_block,
                gsl.clone(),
                Timestamp::now(),
                job_options,
                TxMergeOrigin::Mempool,
            )
            .await
        };

        // start the task running
        let jh = tokio::task::spawn(compose_task);

        // wait a little while for a job to get added to the queue.
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;

        // now cancel the job and wait for the task to complete (after job cancellation)
        cancel_job_tx.send(()).unwrap();
        let job_result = jh.await?;

        // we must receive an error
        let error = job_result.unwrap_err();

        println!("error: {}", error);

        // the error must indicate the job was cancelled.
        let job_cancelled = matches!(
            error.root_cause().downcast_ref::<CreateProofError>(),
            Some(CreateProofError::JobHandleError(
                JobHandleError::JobCancelled
            ))
        );

        assert!(job_cancelled);

        Ok(())
    }

    // tests that Stop/Start mining messages work as expected while composing.
    //
    // This test spawns task that executes the mining loop ie mine().
    // and then sends StopMining, StartMining messages to the task.
    //
    // The StopMining message causes a job-cancelation message to be sent to
    // prove_concensus_program() which forwards to to proving job.
    //
    // The result is that the composer_task terminates early with a JobCancelled error and for
    // correct behavior, that error must not cause the mining loop to shut-down.
    //
    // The test verifies that the mining status actually changes after each message is
    // sent and that the mining loop continues processing.
    #[traced_test]
    #[apply(shared_tokio_runtime)]
    async fn msg_from_main_does_not_crash_composer() -> anyhow::Result<()> {
        let network = Network::Testnet(42);
        let cli_args = cli_args::Args {
            compose: true,
            network,
            tx_proving_capability: Some(TxProvingCapability::SingleProof),
            ..Default::default()
        };
        let global_state_lock =
            mock_genesis_global_state(2, WalletEntropy::devnet_wallet(), cli_args).await;

        let (miner_to_main_tx, _miner_to_main_rx) =
            mpsc::channel::<MinerToMain>(MINER_CHANNEL_CAPACITY);
        let (main_to_miner_tx, main_to_miner_rx) =
            mpsc::channel::<MainToMiner>(MINER_CHANNEL_CAPACITY);

        // create a task that for the mining-loop
        let mine_task = mine(
            main_to_miner_rx,
            miner_to_main_tx,
            global_state_lock.clone(),
        );

        // spawn the mining-loop task.
        let jh = tokio::task::spawn(mine_task);

        let timeout = std::time::Duration::from_secs(5);

        // wait until mining-status is Composing.
        // we should have a proving job in queue
        let gsl = global_state_lock.clone();
        wait_until(timeout, move || {
            let gsl = gsl.clone();
            async move {
                matches!(
                    gsl.lock_guard().await.mining_state.mining_status,
                    MiningStatus::Composing(_)
                )
            }
        })
        .await?;

        // send StopMining message to the mining loop
        main_to_miner_tx.send(MainToMiner::StopMining).await?;

        // wait until mining status is inactive.
        // job should have been cancelled and removed from queue, but we have no way to verify
        let gsl2 = global_state_lock.clone();
        wait_until(timeout, move || {
            let gsl2 = gsl2.clone();
            async move {
                matches!(
                    gsl2.lock_guard().await.mining_state.mining_status,
                    MiningStatus::Inactive
                )
            }
        })
        .await?;

        // send StartMining message to the mining loop
        main_to_miner_tx.send(MainToMiner::StartMining).await?;

        // wait until mining-status is Composing again.
        // there should be a proving job in queue again
        let gsl3 = global_state_lock.clone();
        wait_until(timeout, move || {
            let gsl3 = gsl3.clone();
            async move {
                matches!(
                    gsl3.lock_guard().await.mining_state.mining_status,
                    MiningStatus::Composing(_)
                )
            }
        })
        .await?;

        // wait a bit longer for mine-loop processing.
        tokio::time::sleep(timeout).await;

        // ensure mine-loop is still up and running.
        assert!(!main_to_miner_tx.is_closed());
        assert!(!jh.is_finished());

        // abort the mining task, so we can ensure that cancels the job also.
        jh.abort();
        let _ = jh.await;

        // ensure mine-loop is gone.
        assert!(main_to_miner_tx.is_closed());

        Ok(())
    }

    /// A test for difficulty reset logic, which occurs for the TestnetMock
    /// network.
    ///
    /// note: or any future network that returns a Some value from
    /// Network::difficulty_reset_interval()
    ///
    /// The test performs guessing (via guess_worker()) for 20 blocks
    /// and simulates a random block interval between (most) blocks.
    ///
    /// Heights 1, 5, 10, and 15 use a block interval that is >= to
    /// Network::difficulty_reset_interval(), which triggers a difficulty
    /// reset within guess_worker(), under test.
    ///
    /// For each mined block:
    ///  + asserts Block::has_proof_of_work() is true
    ///  + asserts Block::validate().is_ok() is true
    ///
    /// For each block with difficulty reset:
    ///  + asserts block difficulty matches Network::genesis_difficulty()
    ///
    /// For each normal block (without difficulty reset):
    ///  + asserts block difficulty does NOT match Network::genesis_difficulty()
    #[apply(shared_tokio_runtime)]
    async fn testnet_mock_reset_difficulty() -> anyhow::Result<()> {
        let network = Network::TestnetMock;

        // basic setup
        let mut rng = rand::rng();
        let num_guesser_threads = None;
        let num_blocks = 20; // generate 20 blocks
        let mut block_time = Timestamp::now();

        // obtain global state
        let global_state_lock = mock_genesis_global_state(
            2,
            WalletEntropy::devnet_wallet(),
            cli_args::Args::default_with_network(network),
        )
        .await;

        // obtain previous (genesis) block
        let mut prev_block = global_state_lock.lock_guard().await.chain.tip().clone();

        let genesis_difficulty = network.genesis_difficulty();

        // generate 20 blocks
        for block_height in 1..=num_blocks {
            // we simulate a block_interval since doing this in real-time would
            // be too slow.

            // height 1 resets because interval since genesis block is large.
            // 5,10,15 we choose arbitrarily.
            let reset_interval = network.difficulty_reset_interval().unwrap();
            let (block_interval, should_reset) = if [1, 5, 10, 15].contains(&block_height) {
                (reset_interval, true)
            } else {
                // generate random interval between less than target block
                // interval, ensuring that difficulty always increases unless
                // difficulty is reset.
                let interval_millis = rng.random_range(
                    network.minimum_block_time().to_millis()
                        ..network.target_block_interval().to_millis(),
                );
                (Timestamp::millis(interval_millis), false)
            };
            block_time += block_interval;

            // create tx
            let transaction = make_mock_transaction_with_mutator_set_hash(
                vec![],
                vec![],
                prev_block.mutator_set_accumulator_after().unwrap().hash(),
            );

            // gen guesser key
            let guesser_key = GenerationSpendingKey::derive_from_seed(rng.random());

            // generate a block template / proposal
            let transaction = BlockTransaction::upgrade(transaction);
            let block_template = MockBlockGenerator::mock_block_from_tx_without_pow(
                prev_block.clone(),
                transaction,
                guesser_key.to_address().into(),
                network,
            );

            // create channel to listen for guessing results.
            let (worker_task_tx, worker_task_rx) = oneshot::channel::<NewBlockFound>();

            // perform the guessing.
            guess_worker(
                network,
                block_template,
                *prev_block.header(),
                worker_task_tx,
                GuessingConfiguration {
                    num_guesser_threads,
                    address: guesser_key.to_address().into(),
                    override_rng_seed: None,
                    override_timestamp: Some(block_time),
                    override_version: None,
                    guess_rate: Arc::default(),
                },
                None,
            );

            // await a mined block
            let mined_block_info = worker_task_rx.await.unwrap();
            let block = *mined_block_info.block;

            // verify mined block has proof-of-work
            assert!(block.has_proof_of_work(network, prev_block.header()));

            // verify mined block validates
            assert!(block
                .validate(&prev_block, block_time, network)
                .await
                .is_ok());

            let observed_difficulty = block.header().difficulty;
            println!("observed_difficulty: {observed_difficulty}");
            if should_reset {
                assert_eq!(
                    observed_difficulty, genesis_difficulty,
                    "block height: {block_height}. Difficulty must be reset."
                );
            } else {
                assert_ne!(
                    observed_difficulty, genesis_difficulty,
                    "block height: {block_height}. Difficulty must not be reset."
                );
            }

            prev_block = block;
        }

        Ok(())
    }

    #[apply(shared_tokio_runtime)]
    async fn guessing_with_a_seed_is_deterministic() {
        let network = Network::RegTest;
        let genesis = Block::genesis(network);
        let mut rng = StdRng::seed_from_u64(0);
        let guesser_key = GenerationSpendingKey::derive_from_seed(rng.random());
        let transaction = make_mock_transaction_with_mutator_set_hash(
            vec![],
            vec![],
            genesis.mutator_set_accumulator_after().unwrap().hash(),
        );
        let block_template = MockBlockGenerator::mock_block_from_tx_without_pow(
            genesis.clone(),
            BlockTransaction::upgrade(transaction),
            guesser_key.to_address().into(),
            network,
        );
        let block_time = Timestamp::now();

        let guess = || {
            let (worker_task_tx, worker_task_rx) = oneshot::channel::<NewBlockFound>();
            guess_worker(
                network,
                block_template.clone(),
                *genesis.header(),
                worker_task_tx,
                GuessingConfiguration {
                    num_guesser_threads: Some(4),
                    address: guesser_key.to_address().into(),
                    override_rng_seed: Some(55512345),
                    override_timestamp: Some(block_time),
                    override_version: Some(BFieldElement::new(7)),
                    guess_rate: Arc::default(),
                },
                None,
            );
            worker_task_rx
        };
        let first = guess().await.unwrap().block;
        let second = guess().await.unwrap().block;
        assert_eq!(first.header().pow, second.header().pow);
        assert_eq!(first.hash(), second.hash());
        assert_eq!(BFieldElement::new(7), first.header().version);
        first.validate(&genesis, block_time, network).await.unwrap();
    }

    #[apply(shared_tokio_runtime)]
    async fn guessing_stops_when_the_receiver_is_dropped() {
        let network = Network::RegTest;
        let genesis = Block::genesis(network);
        let mut rng = StdRng::seed_from_u64(0);
        let guesser_key = GenerationSpendingKey::derive_from_seed(rng.random());
        let transaction = make_mock_transaction_with_mutator_set_hash(
            vec![],
            vec![],
            genesis.mutator_set_accumulator_after().unwrap().hash(),
        );
        let block_template = MockBlockGenerator::mock_block_from_tx_without_pow(
            genesis.clone(),
            BlockTransaction::upgrade(transaction),
            guesser_key.to_address().into(),
            network,
        );
        // A parent whose difficulty keeps the run from finding a block at
        // once, dated now so the difficulty is not reset.
        let now = Timestamp::now();
        let mut genesis_header = *genesis.header();
        genesis_header.difficulty = Difficulty::new([100_000_000, 0, 0, 0, 0]);
        genesis_header.timestamp = now;

        let (worker_task_tx, worker_task_rx) = oneshot::channel::<NewBlockFound>();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            guess_worker(
                network,
                block_template,
                genesis_header,
                worker_task_tx,
                GuessingConfiguration {
                    num_guesser_threads: Some(4),
                    address: guesser_key.to_address().into(),
                    override_rng_seed: Some(0),
                    override_timestamp: Some(now),
                    override_version: None,
                    guess_rate: Arc::default(),
                },
                None,
            );
            done_tx.send(()).unwrap();
        });

        std::thread::sleep(Duration::from_millis(300));
        drop(worker_task_rx);
        assert!(
            done_rx.recv_timeout(Duration::from_secs(5)).is_ok(),
            "guessing must stop once nobody can receive a block"
        );
    }
}
