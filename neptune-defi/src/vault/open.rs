//! The open vaults: those on the chain that no block spent. Every vault is
//! announced with all that spending it takes, so the chain alone gives them.

use std::collections::HashMap;
use std::collections::HashSet;

use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;
use neptune_mutator_set::removal_record::absolute_index_set::AbsoluteIndexSet;
use rand::seq::IteratorRandom;
use tasm_lib::prelude::Tip5;
use tasm_lib::triton_vm::prelude::BFieldCodec;

use super::Vault;
use super::VaultAnnouncement;
use crate::chain::BlockId;
use crate::chain::ObservedBlock;
use crate::driver::ChainState;

/// A vault on the chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenVault {
    pub announcement: VaultAnnouncement,
    pub aocl_leaf_index: u64,
    pub holding: NativeCurrencyAmount,
    created_in: BlockId,

    /// The block that spent the vault, if one did. The vault is kept for as
    /// long as a reorganization may undo that.
    spent_in: Option<BlockId>,
}

impl OpenVault {
    /// The absolute index set that the vault's spend reveals.
    pub fn absolute_index_set(&self) -> AbsoluteIndexSet {
        AbsoluteIndexSet::compute(
            Tip5::hash(&self.announcement.utxo),
            self.announcement.sender_randomness,
            self.announcement.receiver_preimage,
            self.aocl_leaf_index,
        )
    }
}

/// The vaults of one vault type script, in step with the chain.
#[derive(Debug)]
pub struct OpenVaults {
    vault: Vault,
    vaults: HashMap<AbsoluteIndexSet, OpenVault>,
    depth: u64,
}

impl OpenVaults {
    /// The vaults of `vault` before any block. A reorganization undoes at most
    /// `depth` blocks.
    pub fn new(vault: Vault, depth: u64) -> Self {
        Self {
            vault,
            vaults: HashMap::new(),
            depth,
        }
    }

    /// The vaults that no block spent.
    pub fn open(&self) -> impl Iterator<Item = &OpenVault> {
        self.vaults
            .values()
            .filter(|vault| vault.spent_in.is_none())
    }

    /// A vault to withdraw `amount` from: one chosen at random among the open
    /// ones that hold at least that much and are not `excluded`. Withdrawals
    /// made at the same time then rarely spend the same vault, of which only one
    /// could be confirmed.
    pub fn choose(
        &self,
        amount: NativeCurrencyAmount,
        excluded: &HashSet<AbsoluteIndexSet>,
    ) -> Option<&OpenVault> {
        self.open()
            .filter(|vault| vault.holding >= amount)
            .filter(|vault| !excluded.contains(&vault.absolute_index_set()))
            .choose(&mut rand::rng())
    }

    /// What the vault that `announcement` announces holds, if it is a vault of
    /// this type script.
    fn holding(&self, announcement: &VaultAnnouncement) -> Option<NativeCurrencyAmount> {
        let vaultee = announcement.utxo.coins().first()?;
        let holding = *NativeCurrencyAmount::decode(&vaultee.state).ok()?;
        (self.vault.vault_utxo(holding) == announcement.utxo).then_some(holding)
    }
}

impl ChainState for OpenVaults {
    /// An announcement may be of a vault that the block does not create, or be
    /// repeated, so only the block's outputs tell which vaults there are. One
    /// with a vault's marker passed the vault type script.
    fn apply(&mut self, block: &ObservedBlock) {
        for spent in &block.spent {
            if let Some(vault) = self.vaults.get_mut(spent) {
                vault.spent_in = Some(block.id);
            }
        }
        for announcement in &block.announcements {
            let Some(announcement) = VaultAnnouncement::decode(announcement) else {
                continue;
            };
            let Some(holding) = self.holding(&announcement) else {
                continue;
            };
            let record = announcement.addition_record();
            for (aocl_leaf_index, output) in (block.first_leaf_index..).zip(&block.outputs) {
                if *output == record {
                    let vault = OpenVault {
                        announcement: announcement.clone(),
                        aocl_leaf_index,
                        holding,
                        created_in: block.id,
                        spent_in: None,
                    };
                    self.vaults.insert(vault.absolute_index_set(), vault);
                }
            }
        }

        let height = block.id.height.value();
        self.vaults.retain(|_, vault| {
            vault
                .spent_in
                .is_none_or(|spent_in| spent_in.height.value() + self.depth > height)
        });
    }

    fn roll_back_to(&mut self, ancestor: BlockId) {
        self.vaults
            .retain(|_, vault| vault.created_in.height <= ancestor.height);
        for vault in self.vaults.values_mut() {
            vault.spent_in = vault
                .spent_in
                .filter(|spent_in| spent_in.height <= ancestor.height);
        }
    }
}

#[cfg(test)]
mod tests {
    use neptune_consensus::transaction::announcement::Announcement;
    use neptune_consensus::transaction::utxo::Utxo;
    use neptune_mutator_set::addition_record::AdditionRecord;
    use tasm_lib::prelude::Digest;

    use super::*;
    use crate::wallet::scan::tests::block;

    const DEPTH: u64 = 3;

    fn npt(amount: u32) -> NativeCurrencyAmount {
        NativeCurrencyAmount::coins(amount)
    }

    fn announce(utxo: Utxo) -> (AdditionRecord, Announcement) {
        let announcement = VaultAnnouncement {
            sender_randomness: rand::random(),
            receiver_preimage: rand::random(),
            utxo,
        };
        (announcement.addition_record(), announcement.announcement())
    }

    fn new_vault(holding: u32) -> (AdditionRecord, Announcement) {
        announce(Vault::vnpt().vault_utxo(npt(holding)))
    }

    /// The leafs and holdings of the open vaults.
    fn open(vaults: &OpenVaults) -> Vec<(u64, NativeCurrencyAmount)> {
        let mut open: Vec<_> = vaults
            .open()
            .map(|vault| (vault.aocl_leaf_index, vault.holding))
            .collect();
        open.sort_by_key(|(leaf, _)| *leaf);
        open
    }

    fn index_set_at(vaults: &OpenVaults, leaf: u64) -> AbsoluteIndexSet {
        let at_leaf = |vault: &&OpenVault| vault.aocl_leaf_index == leaf;
        vaults.open().find(at_leaf).unwrap().absolute_index_set()
    }

    /// Exactly the outputs that are vaults of this type script are tracked, at
    /// their leafs: not a vault announced without being created, not one of
    /// another type script, and not one under another lock script.
    #[test]
    fn exactly_the_vaults_created_are_open() {
        let mut vaults = OpenVaults::new(Vault::vnpt(), DEPTH);
        let (_, only_announced) = new_vault(9);
        let another = Vault::new(rand::random()).vault_utxo(npt(8));
        let coins = Vault::vnpt().vault_utxo(npt(7)).coins().to_vec();
        let locked = Utxo::new(Digest::default(), coins);
        let (absent, _) = new_vault(6);
        let created = block(
            1,
            100,
            vec![
                (absent, only_announced),
                new_vault(5),
                announce(another),
                announce(locked),
                new_vault(4),
            ],
            vec![],
        );
        vaults.apply(&created);
        assert_eq!(vec![(101, npt(5)), (104, npt(4))], open(&vaults));
    }

    /// A spent vault is no longer open, and a reorganization that undoes the
    /// spend, or the creation, undoes just that. A spent vault is kept for as
    /// long as that can happen, and no longer.
    #[test]
    fn a_reorganization_undoes_spends_and_creations() {
        let mut vaults = OpenVaults::new(Vault::vnpt(), DEPTH);
        let first = block(1, 0, vec![new_vault(5), new_vault(6)], vec![]);
        vaults.apply(&first);
        let spent = index_set_at(&vaults, 0);
        let second = block(2, 10, vec![new_vault(7)], vec![spent]);
        vaults.apply(&second);
        assert_eq!(vec![(1, npt(6)), (10, npt(7))], open(&vaults));

        vaults.roll_back_to(first.id);
        assert_eq!(vec![(0, npt(5)), (1, npt(6))], open(&vaults));

        vaults.apply(&second);
        for height in 3..5 {
            vaults.apply(&block(height, 10 * height, vec![], vec![]));
        }
        assert!(vaults.vaults.contains_key(&spent));
        vaults.apply(&block(5, 50, vec![], vec![]));
        assert!(!vaults.vaults.contains_key(&spent));
        assert_eq!(vec![(1, npt(6)), (10, npt(7))], open(&vaults));
    }

    /// The vault chosen is open, not excluded, and holds enough, which one that
    /// holds exactly the amount does. Every such vault is chosen at times.
    #[test]
    fn any_vault_that_holds_enough_is_chosen() {
        let mut vaults = OpenVaults::new(Vault::vnpt(), DEPTH);
        let created = [4, 5, 6, 7, 8].map(new_vault);
        vaults.apply(&block(1, 0, created.into(), vec![]));
        let spent = index_set_at(&vaults, 4);
        let excluded = HashSet::from([index_set_at(&vaults, 3)]);
        vaults.apply(&block(2, 10, vec![], vec![spent]));

        let chosen: HashSet<_> = (0..200)
            .map(|_| vaults.choose(npt(5), &excluded).unwrap().aocl_leaf_index)
            .collect();
        assert_eq!(HashSet::from([1, 2]), chosen);

        let above = NativeCurrencyAmount::from_nau(npt(6).to_nau() + 1);
        assert!(vaults.choose(above, &excluded).is_none());
        assert!(vaults.choose(above, &HashSet::new()).is_some());
    }
}
