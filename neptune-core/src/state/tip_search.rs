use std::collections::HashSet;

use libp2p::PeerId;
use neptune_consensus::block::Block;
use neptune_mutator_set::mutator_set_accumulator::MutatorSetAccumulator;
use neptune_primitives::difficulty_control::ProofOfWork;

/// A block that is valid by its chain proof, from which a node that does not
/// have the block's ancestors can start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TipCandidate {
    pub(crate) block: Block,

    /// The mutator set accumulator after the block's parent.
    pub(crate) parent_accumulator: MutatorSetAccumulator,

    /// The proof-of-work amount since the activation of chain proofs.
    pub(crate) work_since_activation: ProofOfWork,
}

/// The search for the block that a node starts from when it does not have
/// that block's ancestors.
#[derive(Debug, Clone)]
pub(crate) struct TipSearch {
    /// The number of peers that must have offered a candidate before one is
    /// chosen.
    num_peers_required: usize,

    /// The peers that have offered a candidate.
    peers: HashSet<PeerId>,

    /// The candidate with the most work since activation of all that were
    /// offered, and the peer that offered it.
    best: Option<(PeerId, TipCandidate)>,
}

impl TipSearch {
    pub(crate) fn new(num_peers_required: usize) -> Self {
        Self {
            num_peers_required,
            peers: HashSet::new(),
            best: None,
        }
    }

    /// Record a candidate from the given peer, unless a candidate was chosen
    /// already. Candidates are assumed to be valid blocks.
    ///
    /// Returns the chosen candidate and the peer that offered it, if this
    /// offer is the one that makes enough peers have offered. The chosen
    /// candidate is the one with the most work since activation.
    pub(crate) fn offer(
        &mut self,
        peer: PeerId,
        candidate: TipCandidate,
    ) -> Option<(PeerId, &TipCandidate)> {
        if self.is_settled() {
            return None;
        }

        self.peers.insert(peer);
        let is_better = self
            .best
            .as_ref()
            .is_none_or(|(_, best)| best.work_since_activation < candidate.work_since_activation);
        if is_better {
            self.best = Some((peer, candidate));
        }

        let is_settled = self.is_settled();
        self.best
            .as_ref()
            .filter(|_| is_settled)
            .map(|(best_peer, best)| (*best_peer, best))
    }

    /// Forget all candidates, if the best one was offered by the given peer.
    ///
    /// Returns whether the candidates were forgotten. If so, the peers must be
    /// asked for candidates again.
    pub(crate) fn restart_if_best_is_from(&mut self, peer: PeerId) -> bool {
        let is_from_peer = self
            .best
            .as_ref()
            .is_some_and(|(best_peer, _)| *best_peer == peer);
        if is_from_peer {
            self.peers.clear();
            self.best = None;
        }

        is_from_peer
    }

    /// The chosen candidate. `None` until enough peers have shared.
    pub(crate) fn chosen(&self) -> Option<&TipCandidate> {
        self.best
            .as_ref()
            .filter(|_| self.is_settled())
            .map(|(_, best)| best)
    }

    /// Whether enough peers have offered a candidate.
    fn is_settled(&self) -> bool {
        self.peers.len() >= self.num_peers_required
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub(crate) mod tests {
    use itertools::Itertools;
    use neptune_primitives::difficulty_control::Difficulty;
    use neptune_primitives::network::Network;
    use num_traits::Zero;

    use super::*;

    fn candidate(work: u32) -> TipCandidate {
        let block = Block::genesis(Network::Main);
        let parent_accumulator = block.mutator_set_accumulator_after().unwrap();
        let mut work_since_activation = ProofOfWork::zero();
        for _ in 0..work {
            work_since_activation = work_since_activation + Difficulty::MINIMUM;
        }

        TipCandidate {
            block,
            parent_accumulator,
            work_since_activation,
        }
    }

    #[test]
    fn candidate_with_most_work_is_chosen_when_enough_peers_have_offered() {
        let peers = [PeerId::random(), PeerId::random(), PeerId::random()];
        let works = [1, 2, 3];

        // Offer in every order, from one, two and three peers.
        for num_peers_required in 1..=3 {
            for offers in (0..3).permutations(3) {
                for num_peers in 1..=3 {
                    let mut search = TipSearch::new(num_peers_required);
                    let mut best = (peers[0], 0);
                    let mut offering_peers = HashSet::new();
                    for &offer in &offers {
                        let peer = peers[offer % num_peers];
                        let was_settled = offering_peers.len() >= num_peers_required;
                        offering_peers.insert(peer);
                        if works[offer] > best.1 {
                            best = (peer, works[offer]);
                        }

                        let chosen = search
                            .offer(peer, candidate(works[offer]))
                            .map(|(peer, candidate)| (peer, candidate.clone()));
                        let is_settled = offering_peers.len() >= num_peers_required;
                        let expected =
                            (is_settled && !was_settled).then(|| (best.0, candidate(best.1)));
                        assert_eq!(expected, chosen);
                    }
                }
            }
        }
    }

    #[test]
    fn search_is_restarted_only_when_the_peer_with_the_best_candidate_is_lost() {
        let [light_peer, heavy_peer] = [(); 2].map(|()| PeerId::random());
        for num_peers_required in [2, 3] {
            let mut search = TipSearch::new(num_peers_required);
            assert!(!search.restart_if_best_is_from(heavy_peer));
            search.offer(light_peer, candidate(1));
            search.offer(heavy_peer, candidate(2));

            let is_chosen = search.chosen().is_some();
            assert!(!search.restart_if_best_is_from(light_peer));
            assert_eq!(is_chosen, search.chosen().is_some());

            // All offers are forgotten, so that many peers must offer again.
            assert!(search.restart_if_best_is_from(heavy_peer));
            for num_offers in 1..=num_peers_required {
                let chosen = search.offer(PeerId::random(), candidate(1));
                assert_eq!(num_offers == num_peers_required, chosen.is_some());
            }
        }
    }

    #[test]
    fn first_candidate_is_kept_when_another_has_the_same_work() {
        let first = TipCandidate {
            parent_accumulator: MutatorSetAccumulator::default(),
            ..candidate(1)
        };
        let second = candidate(1);
        assert_ne!(first, second);

        let mut search = TipSearch::new(2);
        let first_peer = PeerId::random();
        assert!(search.offer(first_peer, first.clone()).is_none());
        assert_eq!(
            Some((first_peer, &first)),
            search.offer(PeerId::random(), second)
        );
    }
}
