// The Triton assembly macros recurse once per token.
#![recursion_limit = "2048"]

// Re-exported at the crate root so the `BFieldCodec`/`TasmObject` derive macros
// (which generate `crate::twenty_first` / `crate::triton_vm` / `crate::tasm_lib`
// paths) resolve.
pub use tasm_lib;
pub use tasm_lib::prelude::triton_vm;
pub use tasm_lib::prelude::twenty_first;

pub mod chain;
pub mod cookie;
pub mod driver;
pub mod plugin;
pub mod standing_swap_order;
pub mod vault;
pub mod wallet;
