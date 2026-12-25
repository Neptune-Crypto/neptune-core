//! The coinbase transaction that fills a SOFuN order.

use std::fmt;

use neptune_consensus::block::pow::LustrationStatus;
use neptune_consensus::block::Block;
use neptune_consensus::block::MINING_REWARD_TIME_LOCK_PERIOD;
use neptune_consensus::transaction::announcement::Announcement;
use neptune_consensus::transaction::primitive_witness::PrimitiveWitness;
use neptune_consensus::transaction::transparent_input::TransparentInput;
use neptune_consensus::transaction::utxo::Utxo;
use neptune_consensus::transaction::utxo_triple::UtxoTriple;
use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;
use neptune_mutator_set::ms_membership_proof::MsMembershipProof;
use neptune_mutator_set::mutator_set_accumulator::MutatorSetAccumulator;
use neptune_primitives::block_height::BlockHeight;
use neptune_primitives::network::Network;
use neptune_primitives::timestamp::Timestamp;
use neptune_wallet::address::ReceivingAddress;
use neptune_wallet::transaction_details::TransactionDetails;
use neptune_wallet::transaction_output::TxOutput;
use neptune_wallet::unlocked_utxo::UnlockedUtxo;
use neptune_wallet::utxo_notification::UtxoNotificationMethod;
use num_traits::CheckedSub;
use num_traits::Zero;

use super::super::order_book::Order;
use super::Sofun;
use super::GRID_STEP;
use super::NUM_GRID_POINTS;
use crate::vault::Vault;
use crate::wallet::build::output;
use crate::wallet::build::Recipient;

/// Everything a fill depends on besides the order.
#[derive(Debug, Clone)]
pub struct FillTerms {
    /// The height of the block the fill is for.
    pub height: BlockHeight,

    /// The fill's timestamp.
    pub timestamp: Timestamp,

    /// The mutator set after the block's parent.
    pub mutator_set: MutatorSetAccumulator,

    /// The order UTXO's membership proof against `mutator_set`.
    pub membership_proof: MsMembershipProof,

    /// The parent's lustration status, if lustration is in force at the
    /// block's height.
    pub lustration_status: Option<LustrationStatus>,

    /// Where the composer's share of NPT goes, with an on-chain notification.
    pub composer: ReceivingAddress,

    /// Where the order's vNPT goes, with an on-chain notification.
    pub tokens: Recipient,

    pub network: Network,
}

/// Why an order cannot be filled on the given terms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FillError {
    /// The order is for a generation whose block subsidy is not the block's.
    WrongSubsidy,

    /// No point of the order's grid is time-locked for three years from the
    /// fill's timestamp.
    GridRunOut,
}

impl fmt::Display for FillError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongSubsidy => write!(f, "the order is for another block subsidy"),
            Self::GridRunOut => write!(f, "the order's grid ends too early"),
        }
    }
}

impl std::error::Error for FillError {}

/// The primitive witness of the coinbase transaction that fills `order` in
/// the block `terms` describe.
///
/// The transaction claims the whole block subsidy `C` and pays no fee, so the
/// composer keeps what a guesser would otherwise get; a fill pays the composer
/// only when they guess their own blocks. It spends the order UTXO, which holds
/// `X` vNPT and no NPT, through the fill path of its lock script, and pays:
///
///  - the reward, `⌊C/2⌋` NPT, at the first point of the order's grid that
///    is time-locked for three years and one grid step from the timestamp, or
///    for three years if none is, the step being headroom against a later
///    timestamp. The rule that at least half of the total output `C` be
///    time-locked asks for exactly this much;
///  - the rest, `⌈C/2⌉` NPT, to the composer, liquid;
///  - the `X` vNPT to the composer too, at another address, since
///    `neptune-core`'s built-in wallet does not hold vNPT.
///
/// It lustrates the order UTXO if the lustration status says it must.
pub fn fill_witness(
    order: &Order<Sofun>,
    terms: &FillTerms,
) -> Result<PrimitiveWitness, FillError> {
    let subsidy = Block::block_subsidy(terms.height);
    if order.order.subsidy() != subsidy {
        return Err(FillError::WrongSubsidy);
    }

    let locked_until = terms.timestamp + MINING_REWARD_TIME_LOCK_PERIOD;
    let rewards = (0..NUM_GRID_POINTS).filter_map(|k| order.order.reward(k));
    let released_by = |reward: &UtxoTriple, date| {
        reward
            .utxo
            .release_date()
            .is_some_and(|release| release >= date)
    };
    let reward = rewards
        .clone()
        .find(|reward| released_by(reward, locked_until + GRID_STEP))
        .or_else(|| {
            rewards
                .clone()
                .find(|reward| released_by(reward, locked_until))
        })
        .ok_or(FillError::GridRunOut)?;

    let own = subsidy
        .checked_sub(&order.order.demanded_amount())
        .expect("the reward is half the total output");
    let vnpt = Vault::vnpt();
    let (tokens, tokens_announcement) = output(
        &terms.tokens,
        vec![vnpt.token(order.order.offered_amount())],
    );

    let order_utxo = order.order.order_utxo();
    let lustrations = terms
        .lustration_status
        .map(|status| {
            Announcement::lustration_announcements(
                status,
                &[TransparentInput {
                    utxo: order_utxo.utxo.clone(),
                    aocl_leaf_index: order.id.0,
                    sender_randomness: order.order.offered_sender_randomness(),
                    receiver_preimage: order.order.offered_receiver_preimage(),
                }],
            )
        })
        .unwrap_or_default();

    // The fill witness points into the kernel's outputs, so it is computed
    // from the kernel. The kernel does not depend on any lock script witness,
    // so the cancel witness stands in until then.
    let lock_script = order.order.lock_script();
    let details = TransactionDetails::new(
        UnlockedUtxo::unlock(
            order_utxo.utxo,
            lock_script.cancel(&[0; 32]),
            terms.membership_proof.clone(),
        ),
        vec![
            TxOutput::new(
                reward.utxo.clone(),
                reward.sender_randomness,
                reward.receiver_digest,
                UtxoNotificationMethod::None,
                false,
                false,
            ),
            TxOutput::onchain_utxo(
                Utxo::new_native_currency(terms.composer.lock_script_hash(), own),
                rand::random(),
                terms.composer.clone(),
                true,
            ),
            tokens,
        ],
        NativeCurrencyAmount::zero(),
        Some(subsidy),
        terms.timestamp,
        terms.mutator_set.clone(),
        terms.network,
    )
    .with_announcements(lustrations.into_iter().chain(tokens_announcement));

    let mut witness = details
        .primitive_witness_with(|type_script, kernel, inputs, outputs| {
            (type_script == vnpt.hash())
                .then(|| vnpt.type_script_and_witness(kernel, inputs, outputs))
        })
        .expect("a fill's coins are NPT, time locks and vNPT");
    witness.lock_scripts_and_witnesses[0] = lock_script
        .fill(&witness.kernel)
        .expect("the kernel pays the reward");

    Ok(witness)
}

#[cfg(test)]
mod tests {
    use neptune_consensus::block::Block;
    use neptune_consensus::chaintx::forge::forge;
    use neptune_consensus::consensus_rule_set::ConsensusRuleSet;
    use neptune_consensus::proof_abstractions::proof_builder::ProofBuilder;
    use neptune_consensus::proof_abstractions::tasm::program::TritonProgram;
    use neptune_consensus::proof_abstractions::triton_vm_job_queue::vm_job_queue;
    use neptune_consensus::proof_abstractions::verifier::verify;
    use neptune_consensus::proof_abstractions::SecretWitness;
    use neptune_consensus::transaction::validity::collect_lock_scripts::CollectLockScripts;
    use neptune_consensus::transaction::validity::collect_lock_scripts::CollectLockScriptsWitness;
    use neptune_consensus::transaction::validity::collect_type_scripts::CollectTypeScripts;
    use neptune_consensus::transaction::validity::collect_type_scripts::CollectTypeScriptsWitness;
    use neptune_consensus::transaction::validity::kernel_to_outputs::KernelToOutputs;
    use neptune_consensus::transaction::validity::kernel_to_outputs::KernelToOutputsWitness;
    use neptune_consensus::transaction::validity::proof_collection::ProofCollection;
    use neptune_consensus::transaction::validity::single_proof::fix_link_tx;
    use neptune_consensus::transaction::validity::single_proof::SingleProof;
    use neptune_mutator_set::commit;
    use neptune_primitives::block_height::BLOCKS_PER_GENERATION;
    use neptune_primitives::mast_hash::MastHash;
    use neptune_wallet::address::generation_address::GenerationReceivingAddress;
    use neptune_wallet::address::generation_address::GenerationSpendingKey;
    use neptune_wallet::address::SpendingKey;
    use tasm_lib::prelude::Digest;
    use tasm_lib::prelude::Tip5;

    use super::*;
    use crate::chain::BlockId;
    use crate::standing_swap_order::order_book::OrderId;
    use crate::standing_swap_order::sofun::SofunParams;
    use crate::standing_swap_order::sso_lock_script::Sha3HashLock;
    use crate::standing_swap_order::StandingSwapOrder;
    use crate::wallet::prove::link_primitive_witness;
    use crate::wallet::prove::proof_job_options;
    use crate::wallet::scan::tests::account;
    use crate::wallet::scan::Scanner;
    use crate::wallet::signing::SigningKey;

    const NOW: Timestamp = Timestamp::millis(1_800_000_000_000);

    /// An order offering `offered`, whose grid starts three years and a day
    /// after [`NOW`], confirmed as the only UTXO of a mutator set; and the
    /// terms for filling it at [`NOW`] in a block of generation 0.
    fn order_and_terms(offered: NativeCurrencyAmount) -> (Order<Sofun>, FillTerms) {
        order_and_terms_in(0, offered)
    }

    /// Like [`order_and_terms`], for a block of generation `epoch`.
    fn order_and_terms_in(epoch: u32, offered: NativeCurrencyAmount) -> (Order<Sofun>, FillTerms) {
        let order = StandingSwapOrder::<Sofun>::new(
            offered,
            SofunParams {
                d_zero: NOW + MINING_REWARD_TIME_LOCK_PERIOD + Timestamp::days(1),
                epoch,
            },
            rand::random(),
            rand::random(),
            rand::random(),
            rand::random(),
        )
        .unwrap();

        let order_utxo = order.order_utxo();
        let mut mutator_set = MutatorSetAccumulator::default();
        let membership_proof = mutator_set.prove(
            Tip5::hash(&order_utxo.utxo),
            order.offered_sender_randomness(),
            order.offered_receiver_preimage(),
        );
        mutator_set.add(&order_utxo.addition_record());

        let order = Order {
            id: OrderId(0),
            opened_in: BlockId {
                height: BlockHeight::genesis(),
                hash: Digest::default(),
            },
            closed_in: None,
            order,
        };
        let terms = FillTerms {
            height: BlockHeight::from(u64::from(epoch) * BLOCKS_PER_GENERATION + 1),
            timestamp: NOW,
            mutator_set,
            membership_proof,
            lustration_status: None,
            composer: GenerationReceivingAddress::derive_from_seed(rand::random()).into(),
            tokens: Recipient::Address(
                GenerationReceivingAddress::derive_from_seed(rand::random()).into(),
            ),
            network: Network::RegTest,
        };
        (order, terms)
    }

    /// The fill is valid, claims the whole subsidy without a fee, pays the
    /// reward at the first grid point a step clear of three years, and locks
    /// nothing of the composer's.
    #[tokio::test]
    async fn the_fill_is_valid_and_pays_the_reward_with_headroom() {
        let (order, terms) = order_and_terms(NativeCurrencyAmount::coins(10));
        let witness = fill_witness(&order, &terms).unwrap();
        witness.validate().await.unwrap();

        assert_eq!(
            Some(Block::block_subsidy(terms.height)),
            witness.kernel.coinbase
        );
        assert!(witness.kernel.fee.is_zero());
        let reward = order.order.reward(1).unwrap().addition_record();
        assert!(witness.kernel.outputs.contains(&reward));
        assert!(!witness
            .kernel
            .outputs
            .contains(&order.order.reward(0).unwrap().addition_record()));

        let time_locked = witness
            .output_utxos
            .utxos
            .iter()
            .filter(|utxo| utxo.release_date().is_some())
            .count();
        assert_eq!(1, time_locked);
    }

    /// An odd subsidy gives a valid fill too: the reward is its smaller half,
    /// which is what the time-lock rule asks for, since it rounds down.
    #[tokio::test]
    async fn an_odd_subsidy_gives_a_valid_fill() {
        let (order, terms) = order_and_terms_in(39, NativeCurrencyAmount::coins(10));
        assert_eq!(1, Block::block_subsidy(terms.height).to_nau() % 2);
        fill_witness(&order, &terms)
            .unwrap()
            .validate()
            .await
            .unwrap();
    }

    /// The composer finds all the vNPT that the order offers, and `⌈C/2⌉` NPT,
    /// each at the address given for it.
    #[test]
    fn the_composer_finds_the_vnpt_and_their_share() {
        let offered = NativeCurrencyAmount::coins(10);
        let (order, mut terms) = order_and_terms(offered);
        let key = || GenerationSpendingKey::derive_from_seed(rand::random());
        let (composer, tokens) = (key(), key());
        terms.composer = composer.to_address().into();
        terms.tokens = Recipient::Address(tokens.to_address().into());

        let kernel = fill_witness(&order, &terms).unwrap().kernel;
        let subsidy = Block::block_subsidy(terms.height).to_nau();
        let share = NativeCurrencyAmount::from_nau(subsidy - subsidy / 2);
        for (key, coins) in [
            (composer, share.to_native_coins()),
            (tokens, vec![Vault::vnpt().token(offered)]),
        ] {
            let found = SpendingKey::from(key).scan_for_announced_utxos(&kernel);
            assert_eq!(1, found.len());
            assert_eq!(coins, found[0].utxo.coins());
            assert!(kernel.outputs.contains(&found[0].addition_record()));
        }
    }

    /// The vNPT can go to an account of a 24-word phrase, whose address names a
    /// lock script hash.
    #[tokio::test]
    async fn the_vnpt_can_go_to_a_lock_script_hash_address() {
        let (order, mut terms) = order_and_terms(NativeCurrencyAmount::coins(10));
        let (seed_manager, public_keys) = account();
        let address =
            Scanner::ml_dsa(seed_manager, public_keys, 1).receiving_address(terms.network);
        terms.tokens = Recipient::parse(&address, terms.network).unwrap();
        let Recipient::LockScriptHash(address) = &terms.tokens else {
            panic!("not a lock-script-hash address");
        };
        let lock_script_hash = address.lock_script_hash();

        let witness = fill_witness(&order, &terms).unwrap();
        witness.validate().await.unwrap();
        let received: Vec<_> = witness
            .output_utxos
            .utxos
            .iter()
            .filter(|utxo| utxo.lock_script_hash() == lock_script_hash)
            .map(|utxo| utxo.coins().to_vec())
            .collect();
        assert_eq!(
            vec![vec![Vault::vnpt().token(order.order.offered_amount())]],
            received
        );
        // Both of the composer's outputs are announced.
        assert_eq!(2, witness.kernel.announcements.len());
    }

    /// Without a step of headroom on the grid, the fill takes the tightest
    /// point that clears three years.
    #[tokio::test]
    async fn the_tightest_point_serves_when_no_point_has_headroom() {
        let (order, mut terms) = order_and_terms(NativeCurrencyAmount::coins(10));
        let last = order.order.reward(NUM_GRID_POINTS - 1).unwrap();
        terms.timestamp = last.utxo.release_date().unwrap() - MINING_REWARD_TIME_LOCK_PERIOD;

        let witness = fill_witness(&order, &terms).unwrap();
        witness.validate().await.unwrap();
        assert!(witness.kernel.outputs.contains(&last.addition_record()));
    }

    #[test]
    fn an_order_past_its_grid_or_for_another_generation_is_refused() {
        let (order, mut terms) = order_and_terms(NativeCurrencyAmount::coins(10));
        let last = order.order.reward(NUM_GRID_POINTS - 1).unwrap();
        terms.timestamp = last.utxo.release_date().unwrap() - MINING_REWARD_TIME_LOCK_PERIOD
            + Timestamp::millis(1);
        assert_eq!(
            Err(FillError::GridRunOut),
            fill_witness(&order, &terms).map(|_| ())
        );

        let (order, mut terms) = order_and_terms(NativeCurrencyAmount::coins(10));
        terms.height = BlockHeight::new((BLOCKS_PER_GENERATION + 1).into());
        assert_eq!(
            Err(FillError::WrongSubsidy),
            fill_witness(&order, &terms).map(|_| ())
        );
    }

    /// The order UTXO is lustrated if and only if a lustration status asks
    /// for it.
    #[test]
    fn the_order_is_lustrated_when_the_status_asks() {
        let (order, mut terms) = order_and_terms(NativeCurrencyAmount::coins(10));
        let announcements = |terms: &FillTerms| {
            fill_witness(&order, terms)
                .unwrap()
                .kernel
                .announcements
                .iter()
                .filter(|announcement| announcement.looks_like_lustration())
                .count()
        };
        assert_eq!(0, announcements(&terms));

        terms.lustration_status = Some(LustrationStatus {
            counter: NativeCurrencyAmount::coins(1_000_000),
            max_lustrating_aocl_leaf_index: 0,
        });
        assert_eq!(1, announcements(&terms));
    }

    /// The fill is valid whatever the order offers: nothing, one nau, an odd
    /// amount, or more than the block subsidy.
    #[tokio::test]
    async fn the_fill_is_valid_for_any_offered_amount() {
        for offered in [
            NativeCurrencyAmount::from_nau(0),
            NativeCurrencyAmount::from_nau(1),
            NativeCurrencyAmount::coins(13) + NativeCurrencyAmount::from_nau(1),
            NativeCurrencyAmount::coins(1_000_000),
        ] {
            let (order, terms) = order_and_terms(offered);
            let witness = fill_witness(&order, &terms).unwrap();
            assert!(witness.validate().await.is_ok(), "{offered}");
        }
    }

    /// Every program of a fill but one gives a real proof that is valid. The one
    /// left out is `RemovalRecordsIntegrity`, which halts for a coinbase
    /// transaction if and only if it has no inputs, until a hard fork lifts that
    /// rule. RegTest makes mock proofs, so no other test proves a fill. This
    /// prints how long each proof takes.
    ///
    /// Build `neptune-prover` in release mode first, and run this in release
    /// mode, with `--ignored --nocapture`.
    //
    // ponytail: once the fork is in a rule set, `produce_single_proof` under that
    // rule set replaces this list.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "a measurement that takes minutes"]
    async fn fill_proving_cost() {
        let rules = ConsensusRuleSet::HardforkDelta;
        let (order, terms) = order_and_terms(NativeCurrencyAmount::coins(10));
        let witness = fill_witness(&order, &terms).unwrap();
        witness.validate().await.unwrap();

        // Only the claims are taken from this.
        let claims = ProofCollection::produce_mock(&witness, true);
        let lock_scripts = CollectLockScriptsWitness::from(&witness);
        let to_outputs = KernelToOutputsWitness::from(&witness);
        let type_scripts = CollectTypeScriptsWitness::from(&witness);
        let mut proofs = vec![
            (
                CollectLockScripts.program(),
                claims.collect_lock_scripts_claim(rules),
                lock_scripts.nondeterminism(),
            ),
            (
                KernelToOutputs.program(),
                claims.kernel_to_outputs_claim(rules),
                to_outputs.nondeterminism(),
            ),
            (
                CollectTypeScripts.program(),
                claims.collect_type_scripts_claim(rules),
                type_scripts.nondeterminism(),
            ),
        ];
        let lock_scripts = witness.lock_scripts_and_witnesses.iter();
        for (script, claim) in lock_scripts.zip(claims.lock_script_claims(rules)) {
            proofs.push((script.program.clone(), claim, script.nondeterminism()));
        }
        let type_scripts = witness.type_scripts_and_witnesses.iter();
        for (script, claim) in type_scripts.zip(claims.type_script_claims(rules)) {
            proofs.push((script.program.clone(), claim, script.nondeterminism()));
        }
        // Three programs, the bid's lock script, and the type scripts of NPT, of
        // the time lock and of vNPT.
        assert_eq!(7, proofs.len());

        for (number, (program, claim, nondeterminism)) in proofs.into_iter().enumerate() {
            let start = std::time::Instant::now();
            let proof = ProofBuilder::new()
                .program(program)
                .claim(claim.clone())
                .nondeterminism(|| nondeterminism)
                .job_queue(vm_job_queue())
                .proof_job_options(proof_job_options(Network::Main))
                .build()
                .await
                .unwrap();
            println!("fill: proof {number} took {:?}", start.elapsed());
            assert!(verify(claim, proof, Network::Main).await);
        }
    }

    /// A real proof of a transaction that cancels a bid, or claims its reward if
    /// the environment variable `CLAIM` is set, is valid. This prints how long it
    /// takes, through the chain pipeline that `neptune-defi-wallet` uses. A
    /// cancellation spends an NPT input too, under the ML-DSA-44 lock script,
    /// since the bid holds no NPT for the fee.
    ///
    /// Run it as [`fill_proving_cost`].
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "a measurement that takes minutes"]
    async fn cancelling_or_claiming_cost() {
        let rules = ConsensusRuleSet::HardforkDelta;
        let is_claim = std::env::var_os("CLAIM").is_some();
        let case = if is_claim { "claim" } else { "cancel" };
        let options = || proof_job_options(Network::Main);
        let witness = cancelling_or_claiming(case);
        witness.validate().await.unwrap();

        let start = std::time::Instant::now();
        let link_tx = forge(
            &link_primitive_witness(witness),
            SingleProof::new(rules).hash(),
            rules,
            vm_job_queue(),
            options(),
        )
        .await
        .unwrap();
        println!("{case}: forged after {:?}", start.elapsed());
        let transaction = fix_link_tx(link_tx, rules, vm_job_queue(), options())
            .await
            .unwrap();
        println!("{case}: proven after {:?}", start.elapsed());
        assert!(transaction.is_valid(Network::Main, rules).await);
    }

    /// The primitive witness of a transaction that cancels a bid, or claims its
    /// reward, as `case` says.
    fn cancelling_or_claiming(case: &str) -> PrimitiveWitness {
        let secret: [u8; 32] = rand::random();
        let hash_lock = Sha3HashLock::from_secret(&secret);
        let preimage: Digest = rand::random();
        let order = StandingSwapOrder::<Sofun>::new(
            NativeCurrencyAmount::coins(10),
            SofunParams {
                d_zero: NOW,
                epoch: 0,
            },
            rand::random(),
            hash_lock.post_image,
            hash_lock.lock_script().hash(),
            preimage.hash(),
        )
        .unwrap();
        let key = SigningKey::from_seed(&rand::random());
        let lock = key.public_key().lock_script();
        let sign = |message| lock.unlock(&key.public_key(), &key.sign(message)).unwrap();
        let to_account = |coins| Utxo::new(lock.lock_script().hash(), coins);

        let fee = NativeCurrencyAmount::coins(1);
        let (inputs, received) = match case {
            "cancel" => {
                let bid = order.order_utxo();
                let npt = to_account(fee.to_native_coins());
                let token = Vault::vnpt().token(order.offered_amount());
                let cancel = order.lock_script().cancel(&secret);
                let inputs = vec![
                    (
                        bid.utxo,
                        order.offered_sender_randomness(),
                        order.offered_receiver_preimage(),
                        cancel,
                    ),
                    (npt, rand::random(), rand::random(), sign(Digest::default())),
                ];
                (inputs, to_account(vec![token]))
            }
            "claim" => {
                let reward = order.reward(0).unwrap();
                let rest = order.demanded_amount().checked_sub(&fee).unwrap();
                let unlock = hash_lock.unlock(&secret);
                let inputs = vec![(reward.utxo, reward.sender_randomness, preimage, unlock)];
                (inputs, to_account(rest.to_native_coins()))
            }
            _ => unreachable!("{case}"),
        };

        let mut mutator_set = MutatorSetAccumulator::default();
        let mut proofs: Vec<(Digest, MsMembershipProof)> = vec![];
        for (utxo, sender_randomness, receiver_preimage, _) in &inputs {
            let item = Tip5::hash(utxo);
            let added = commit(item, *sender_randomness, receiver_preimage.hash());
            for (earlier, proof) in &mut proofs {
                proof
                    .update_from_addition(*earlier, &mutator_set, &added)
                    .unwrap();
            }
            let proof = mutator_set.prove(item, *sender_randomness, *receiver_preimage);
            proofs.push((item, proof));
            mutator_set.add(&added);
        }
        let unlocked = inputs.into_iter().zip(proofs);
        let unlocked = unlocked
            .map(|((utxo, _, _, unlock), (_, proof))| UnlockedUtxo::unlock(utxo, unlock, proof));
        let details = TransactionDetails::new(
            unlocked.collect::<Vec<_>>(),
            vec![TxOutput::no_notification_as_change(
                received,
                rand::random(),
                rand::random(),
            )],
            fee,
            None,
            NOW + Timestamp::days(1),
            mutator_set,
            Network::Main,
        );
        let vnpt = Vault::vnpt();
        let mut witness = details
            .primitive_witness_with(|type_script, kernel, inputs, outputs| {
                (type_script == vnpt.hash())
                    .then(|| vnpt.type_script_and_witness(kernel, inputs, outputs))
            })
            .unwrap();
        if case == "cancel" {
            witness.lock_scripts_and_witnesses[1] = sign(witness.kernel.mast_hash());
        }
        witness
    }

    /// A bid can be cancelled and its reward claimed with the same secret.
    #[tokio::test]
    async fn cancelling_and_claiming_are_valid() {
        for case in ["cancel", "claim"] {
            cancelling_or_claiming(case).validate().await.unwrap();
        }
    }
}
