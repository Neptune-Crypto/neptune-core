//! The bids on the chain, and which of them are an account's own.
//!
//! A bid is a SOFuN order. It is announced with all of its terms, so [`Bids`]
//! follows every bid, whoever placed it, from the chain alone. Which ones are an
//! account's follows from the account's [`BidKeys`], at any time after: an account
//! that connects late, or that was restored from its phrase, needs no second pass
//! over the chain.

use std::collections::HashMap;

use neptune_mutator_set::addition_record::AdditionRecord;
use neptune_mutator_set::removal_record::absolute_index_set::AbsoluteIndexSet;
use neptune_primitives::timestamp::Timestamp;
use tasm_lib::prelude::Digest;
use tasm_lib::prelude::Tip5;
use tasm_lib::triton_vm::prelude::BFieldElement;

use super::Sofun;
use crate::chain::BlockId;
use crate::chain::ObservedBlock;
use crate::driver::ChainState;
use crate::standing_swap_order::order_book::OrderId;
use crate::standing_swap_order::sso_lock_script::Sha3HashLock;
use crate::standing_swap_order::StandingSwapOrder;
use crate::standing_swap_order::Swappable;

/// The largest difference between the indices of two consecutive bids of an
/// account for which the second is still found. The first bid counts as
/// consecutive to index -1.
pub const LOOKAHEAD: usize = 100;

/// The domain separator of a bid's public seed, the ASCII bytes of `seed` read
/// as a big-endian integer.
const SEED_DOMAIN: u64 = 0x73656564;

/// The domain separator of the reward's receiver preimage, the ASCII bytes of
/// `reward` read as a big-endian integer.
const REWARD_DOMAIN: u64 = 0x726577617264;

/// What an account's secrets at one index give a bid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BidKeys {
    /// The bid's seed, which is public.
    pub seed: Digest,

    /// The lock of the bid's cancel path and of its reward.
    pub hash_lock: Sha3HashLock,

    /// The hash of the lock script that is `hash_lock` alone.
    pub reward_lock_script_hash: Digest,

    /// The receiver preimage of the bid's reward. It tells when the reward is
    /// spent, and authorizes nothing.
    pub reward_receiver_preimage: Digest,
}

impl BidKeys {
    /// The keys of the bid whose dapp key is `key`, and whose cancel secret has
    /// SHA3-256 image `image`.
    pub fn new(key: Digest, image: &[u8; 32]) -> Self {
        let derive = |domain| {
            let domain = vec![BFieldElement::new(domain)];
            Tip5::hash_varlen(&[key.values().to_vec(), domain].concat())
        };
        let hash_lock = Sha3HashLock::from_image(image);
        Self {
            seed: derive(SEED_DOMAIN),
            hash_lock,
            reward_lock_script_hash: hash_lock.lock_script().hash(),
            reward_receiver_preimage: derive(REWARD_DOMAIN),
        }
    }

    /// Whether `order` was made with these keys, which is true if and only if
    /// all four of its digests are the ones they give. An order that copies only
    /// some of them could be one that these keys cannot cancel, or whose reward
    /// they cannot claim.
    pub fn made(&self, order: &StandingSwapOrder<Sofun>) -> bool {
        order.seed == self.seed
            && order.cancel_post_image == self.hash_lock.post_image
            && order.reward_lock_script_hash == self.reward_lock_script_hash
            && order.reward_receiver_digest == self.reward_receiver_preimage.hash()
    }
}

/// The reward that a fill paid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reward {
    /// The point of the bid's grid at which the reward is released.
    pub grid_point: u32,

    pub aocl_leaf_index: u64,
}

/// How a bid was closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Closing {
    Cancelled,
    Filled(Reward),
}

/// A bid on the chain.
#[derive(Debug, Clone)]
pub struct Bid {
    pub id: OrderId,
    pub order: StandingSwapOrder<Sofun>,
    pub placed_in: BlockId,

    /// The block that spent the bid, and how, or none if the bid is open.
    pub closed: Option<(BlockId, Closing)>,
}

impl Bid {
    /// The reward that filled the bid, if one did.
    pub fn reward(&self) -> Option<Reward> {
        match self.closed {
            Some((_, Closing::Filled(reward))) => Some(reward),
            _ => None,
        }
    }

    /// When the reward that filled the bid is released, if one did.
    pub fn release_date(&self) -> Option<Timestamp> {
        let reward = self.reward()?;
        self.order.release_date(reward.grid_point)
    }

    /// The absolute index set that claiming the bid's reward reveals, if there
    /// is a reward. The reward is claimed if and only if the mutator set
    /// contains it.
    pub fn reward_index_set(&self, keys: &BidKeys) -> Option<AbsoluteIndexSet> {
        let reward = self.reward()?;
        let utxo = self.order.reward(reward.grid_point)?;
        Some(AbsoluteIndexSet::compute(
            Tip5::hash(&utxo.utxo),
            utxo.sender_randomness,
            keys.reward_receiver_preimage,
            reward.aocl_leaf_index,
        ))
    }

    /// How a block with outputs `outputs`, the first of which became leaf
    /// `first_leaf_index`, closed the bid by spending it.
    ///
    /// The bid's lock script takes the cancel secret or one of its rewards. If
    /// the block pays a reward, the bid is filled, however it was opened.
    fn closing(&self, first_leaf_index: u64, outputs: &[AdditionRecord]) -> Closing {
        let rewards = (0..).zip(self.order.rewards());
        for (grid_point, reward) in rewards {
            let record = reward.addition_record();
            if let Some(position) = outputs.iter().position(|output| *output == record) {
                return Closing::Filled(Reward {
                    grid_point,
                    aocl_leaf_index: first_leaf_index + position as u64,
                });
            }
        }
        Closing::Cancelled
    }
}

/// Every bid on the chain, open or closed.
//
// ponytail: closed bids of others are kept in memory for good, under a kilobyte
// each. Drop them past the reorganization depth, and scan again when an account
// connects, if that ever adds up.
#[derive(Debug, Default)]
pub struct Bids {
    /// The bids, each by the absolute index set that its spend reveals.
    bids: HashMap<AbsoluteIndexSet, Bid>,
}

impl Bids {
    /// The bids that are open, whoever placed them.
    pub fn open(&self) -> impl Iterator<Item = &Bid> {
        self.bids.values().filter(|bid| bid.closed.is_none())
    }

    /// The bids made with one of `keys`, where `keys[i]` are an account's at
    /// index `i`. Each comes with its index, in the order in which they were
    /// placed.
    pub fn own<'a>(&'a self, keys: &[BidKeys]) -> Vec<(usize, &'a Bid)> {
        let by_seed: HashMap<_, _> = keys
            .iter()
            .enumerate()
            .map(|(index, keys)| (keys.seed, (index, keys)))
            .collect();
        let mut own: Vec<_> = self
            .bids
            .values()
            .filter_map(|bid| {
                let (index, keys) = by_seed.get(&bid.order.seed)?;
                keys.made(&bid.order).then_some((*index, bid))
            })
            .collect();
        own.sort_by_key(|(_, bid)| bid.id);
        own
    }

    /// How many keys, from index 0 on, [`Bids::own`] needs to find every bid of
    /// the account of `keys`: [`LOOKAHEAD`] past the last bid that `keys` find.
    /// If that is more than there are `keys`, derive the missing ones and ask
    /// again, since they may find a later bid.
    pub fn keys_needed(&self, keys: &[BidKeys]) -> usize {
        let last = self.own(keys).iter().map(|(index, _)| *index).max();
        last.map_or(0, |last| last + 1) + LOOKAHEAD
    }
}

impl ChainState for Bids {
    /// A bid exists if and only if the block that announces it also outputs its
    /// UTXO.
    fn apply(&mut self, block: &ObservedBlock) {
        for spent in &block.spent {
            if let Some(bid) = self.bids.get_mut(spent) {
                let closing = bid.closing(block.first_leaf_index, &block.outputs);
                bid.closed = Some((block.id, closing));
            }
        }

        let pair_id = Sofun::asset_pair().pair_id();
        for announcement in &block.announcements {
            let Ok(order) = Sofun::recognize(pair_id, &announcement.message) else {
                continue;
            };
            let record = order.order_utxo().addition_record();
            for (leaf, output) in (block.first_leaf_index..).zip(&block.outputs) {
                if *output == record {
                    let id = OrderId(leaf);
                    let bid = Bid {
                        id,
                        order,
                        placed_in: block.id,
                        closed: None,
                    };
                    self.bids.insert(order.absolute_index_set(id), bid);
                }
            }
        }
    }

    fn roll_back_to(&mut self, ancestor: BlockId) {
        self.bids
            .retain(|_, bid| bid.placed_in.height <= ancestor.height);
        for bid in self.bids.values_mut() {
            bid.closed = bid
                .closed
                .filter(|(block, _)| block.height <= ancestor.height);
        }
    }
}

#[cfg(test)]
mod tests {
    use neptune_consensus::transaction::announcement::Announcement;
    use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;

    use super::*;
    use crate::standing_swap_order::sofun::SofunParams;
    use crate::standing_swap_order::sofun::GRID_STEP;
    use crate::standing_swap_order::sofun::NUM_GRID_POINTS;
    use crate::wallet::scan::tests::block;

    type Payment = (AdditionRecord, Announcement);

    /// Distinct keys for every index, as an account has them.
    fn keys(index: u8) -> BidKeys {
        let key = Tip5::hash_varlen(&[BFieldElement::new(index.into())]);
        BidKeys::new(key, &[index; 32])
    }

    fn order(keys: &BidKeys) -> StandingSwapOrder<Sofun> {
        let params = SofunParams {
            d_zero: Timestamp::years(60),
            epoch: 0,
        };
        StandingSwapOrder::<Sofun>::new(
            NativeCurrencyAmount::coins(10),
            params,
            keys.seed,
            keys.hash_lock.post_image,
            keys.reward_lock_script_hash,
            keys.reward_receiver_preimage.hash(),
        )
        .unwrap()
    }

    fn place(order: StandingSwapOrder<Sofun>) -> Payment {
        let record = order.order_utxo().addition_record();
        (record, order.announce(&Sofun::asset_pair()))
    }

    fn pay_reward(order: &StandingSwapOrder<Sofun>, grid_point: u32) -> Payment {
        let reward = order.reward(grid_point).unwrap();
        (reward.addition_record(), Announcement::new(vec![]))
    }

    fn nothing() -> Payment {
        let [canonical_commitment] = rand::random();
        let record = AdditionRecord {
            canonical_commitment,
        };
        (record, Announcement::new(vec![]))
    }

    /// The indices and closings of the bids made with `keys`.
    fn own(bids: &Bids, keys: &[BidKeys]) -> Vec<(usize, Option<Closing>)> {
        bids.own(keys)
            .into_iter()
            .map(|(index, bid)| (index, bid.closed.map(|(_, closing)| closing)))
            .collect()
    }

    /// A bid is cancelled if the block that spends it pays none of its rewards,
    /// and else filled, at the first or the last point of its grid alike. A
    /// reorganization reopens it, and one that undoes its placement forgets it.
    #[test]
    fn a_bid_is_cancelled_or_filled_and_a_reorganization_undoes_it() {
        let keys = [keys(0)];
        let order = order(&keys[0]);
        let spend = order.absolute_index_set(OrderId(101));
        let before = block(1, 0, vec![], vec![]);
        let placed = block(2, 100, vec![nothing(), place(order)], vec![]);
        let mut bids = Bids::default();
        bids.apply(&before);
        bids.apply(&placed);
        assert_eq!(vec![(0, None)], own(&bids, &keys));

        bids.apply(&block(3, 200, vec![nothing()], vec![spend]));
        assert_eq!(vec![(0, Some(Closing::Cancelled))], own(&bids, &keys));

        for grid_point in [0, NUM_GRID_POINTS - 1] {
            bids.roll_back_to(placed.id);
            assert_eq!(vec![(0, None)], own(&bids, &keys));

            let outputs = vec![nothing(), nothing(), pay_reward(&order, grid_point)];
            bids.apply(&block(3, 200, outputs, vec![spend]));
            let reward = Reward {
                grid_point,
                aocl_leaf_index: 202,
            };
            let filled = Closing::Filled(reward);
            assert_eq!(vec![(0, Some(filled))], own(&bids, &keys));
            let (_, bid) = bids.own(&keys)[0];
            let release_date =
                Timestamp::years(60).to_millis() + u64::from(grid_point) * GRID_STEP.to_millis();
            assert_eq!(Some(Timestamp::millis(release_date)), bid.release_date());
        }

        bids.roll_back_to(before.id);
        assert!(own(&bids, &keys).is_empty());
    }

    /// A bid is on the chain only if the block outputs its UTXO, and a reward
    /// paid by a block that does not spend the bid leaves the bid open.
    #[test]
    fn announcements_and_rewards_alone_do_nothing() {
        let keys = [keys(0), keys(1)];
        let [placed, announced] = [order(&keys[0]), order(&keys[1])];
        let only_announced = (nothing().0, place(announced).1);
        let mut bids = Bids::default();
        bids.apply(&block(1, 0, vec![place(placed), only_announced], vec![]));
        bids.apply(&block(2, 10, vec![pay_reward(&placed, 0)], vec![]));
        assert_eq!(vec![(0, None)], own(&bids, &keys));
    }

    /// A bid that copies some of the digests that the keys give, but not all, is
    /// not the account's.
    #[test]
    fn a_bid_with_copied_digests_is_not_own() {
        let keys = [keys(0)];
        let mut orders = [order(&keys[0]); 5];
        orders[1].seed = rand::random();
        orders[2].cancel_post_image = rand::random();
        orders[3].reward_lock_script_hash = rand::random();
        orders[4].reward_receiver_digest = rand::random();
        let mut bids = Bids::default();
        bids.apply(&block(1, 0, orders.map(place).into(), vec![]));
        let own = bids.own(&keys);
        assert_eq!(1, own.len());
        assert_eq!(OrderId(0), own[0].1.id);
    }

    /// The index set that is said to show a claim is the one that spending the
    /// reward's UTXO reveals.
    #[test]
    fn the_reward_is_the_one_that_was_paid() {
        let keys = keys(0);
        let order = order(&keys);
        let mut bids = Bids::default();
        bids.apply(&block(1, 0, vec![place(order)], vec![]));
        let (_, bid) = bids.own(&[keys])[0];
        assert_eq!(None, bid.reward_index_set(&keys));

        let spend = order.absolute_index_set(OrderId(0));
        bids.apply(&block(2, 10, vec![pay_reward(&order, 3)], vec![spend]));
        let (_, bid) = bids.own(&[keys])[0];
        let paid = order.reward(3).unwrap();
        assert_eq!(keys.reward_receiver_preimage.hash(), paid.receiver_digest);
        let index_set = AbsoluteIndexSet::compute(
            Tip5::hash(&paid.utxo),
            paid.sender_randomness,
            keys.reward_receiver_preimage,
            10,
        );
        assert_eq!(Some(index_set), bid.reward_index_set(&keys));
    }

    /// Deriving keys for as long as more are needed finds the bids that follow
    /// the previous one by at most [`LOOKAHEAD`] indices, and no others.
    #[test]
    fn bids_are_found_across_a_gap_of_the_lookahead() {
        let all: Vec<_> = (0..=u8::MAX).map(keys).collect();
        let found = |indices: &[usize]| {
            let placed = indices.iter().map(|&index| place(order(&all[index])));
            let mut bids = Bids::default();
            bids.apply(&block(1, 0, placed.collect(), vec![]));
            let mut derived = 0;
            while derived < bids.keys_needed(&all[..derived]) {
                derived += 1;
            }
            let own = bids.own(&all[..derived]);
            own.into_iter().map(|(index, _)| index).collect::<Vec<_>>()
        };

        assert!(found(&[]).is_empty());
        assert_eq!(vec![99], found(&[99]));
        assert!(found(&[100]).is_empty());
        assert_eq!(vec![5, 104], found(&[5, 104]));
        assert_eq!(vec![5, 105], found(&[5, 105]));
        assert_eq!(vec![5], found(&[5, 106]));
    }
}
