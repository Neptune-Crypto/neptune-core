# What a dapp cannot do yet

These are limits of the interface on the previous pages, not of Neptune Cash.
Where a dapp can work around one, the entry says how.

**Hear about events.** The only thing that `neptune-defi-wallet` tells a dapp
unasked is that the user connected it. A dapp learns that it was disconnected
when its next call fails, and that its transaction was decided by polling
`dapp_transaction` or by following the chain.

**Run outside Rust easily.** The plugin and session protocols are JSON and
HMAC-SHA256. Building a transaction is not: `dapp_transact` answers with
`BFieldCodec` encodings of a `TransactionKernel` and of `SaltedUtxos`, and
`dapp_prove` takes encodings of `TypeScriptAndWitness`. Only the Rust crates
`neptune-consensus` and `tasm-lib` provide these encodings.

**Learn to write a type script here.** A dapp's coins are worth what its type
scripts enforce. How to write a type script for Triton VM, compute its witness,
and keep its proof affordable is not documented here; the type scripts of
`neptune-defi/src/vault/` are the example. The user's machine proves every
transaction, with all its type scripts, and a proof of a transaction of one
input takes about 13 GiB of memory.

**Send large witnesses, or take long.** A list of field elements in JSON holds
at most 4 MiB. A call through `defi_askDapp`, which includes building a
transaction and computing its witnesses, must be answered within 60 seconds.

**Shape its screen further.** A dapp has one screen. Its view is chosen by the
order of the methods. A parameter has no default value, and a box to tick
starts ticked. There is no type for a choice among options, for a percentage,
or for a fraction. The command line cannot type a parameter of rows.

**Tell the user anything outside an answer.** A dapp speaks to the user only in
the answers of its methods, in `dapp_describe` and `dapp_constrained`, and in
the `note` of a transaction, which the user sees as the dapp's claim.

**Estimate a fee.** A dapp names a fee or takes the default.

**Be tested against a mock.** There is no mock of `neptune-defi-wallet` for a
dapp, and no minimal example dapp. `neptune-defi`'s tests start the real
programs on RegTest; `neptune-defi/tests/wallet_daemon.rs` shows how.

**Be drawn on a web page.** The screens are described for any client, and
`neptune-defi-wallet-cli ui` draws them in a terminal. No graphical client
exists yet.
