use tasm_lib::prelude::Digest;

use super::native_currency::NativeCurrency;
use super::native_currency::NativeCurrencyWitness;
use super::time_lock::TimeLock;
use super::time_lock::TimeLockWitness;
use super::TypeScript;
use super::TypeScriptAndWitness;
use super::TypeScriptWitness;
use crate::proof_abstractions::tasm::program::TritonProgram;
use crate::transaction::primitive_witness::SaltedUtxos;
use crate::transaction::transaction_kernel::TransactionKernel;
use crate::transaction::utxo::Coin;

pub fn match_type_script_and_generate_witness(
    type_script_hash: Digest,
    transaction_kernel: TransactionKernel,
    salted_input_utxos: SaltedUtxos,
    salted_output_utxos: SaltedUtxos,
) -> Option<TypeScriptAndWitness> {
    let type_script_and_witness = if type_script_hash == NativeCurrency.hash() {
        NativeCurrencyWitness::new(transaction_kernel, salted_input_utxos, salted_output_utxos)
            .type_script_and_witness()
    } else if type_script_hash == TimeLock.hash() {
        TimeLockWitness::new(transaction_kernel, salted_input_utxos, salted_output_utxos)
            .type_script_and_witness()
    } else {
        return None;
    };
    Some(type_script_and_witness)
}

/// Whether the type script is one that this crate defines: the native
/// currency's or the time lock's.
pub fn is_known_type_script(type_script_hash: Digest) -> bool {
    type_script_hash == NativeCurrency.hash() || type_script_hash == TimeLock.hash()
}

pub(crate) fn is_known_type_script_with_valid_state(coin: &Coin) -> bool {
    NativeCurrency.matches_coin(coin) || TimeLock.matches_coin(coin)
}

pub(crate) fn typescript_name(type_script_hash: Digest) -> &'static str {
    if type_script_hash == NativeCurrency.hash() {
        "native currency"
    } else if type_script_hash == TimeLock.hash() {
        "time lock"
    } else {
        "unknown"
    }
}
