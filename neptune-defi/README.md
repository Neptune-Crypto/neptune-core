# neptune-defi

`neptune-defi` runs `neptune-core` for decentralized-finance protocols on
[Neptune Cash](https://neptune.cash/). Each protocol is a plugin: a separate
process that connects to `neptune-defi`, receives the node's notifications of
new blocks, transactions and block proposals, and reaches the node over its
JSON-RPC.

This crate builds four programs:

- `neptune-defi`, which starts `neptune-core` and serves the plugins.
- `neptune-sofun`, the plugin for SOFuN orders, which keeps the order book in
  step with the chain and has `neptune-core` fill the best order in every
  block it composes.
- `neptune-defi-wallet`, the wallet plugin, a daemon that serves wallets over
  JSON-RPC.
- `neptune-defi-wallet-cli`, its command-line client.

## Installing

`neptune-defi` is not part of the Neptune Cash release, so there is no
installer or prebuilt binary. Build it from source.

1. Install `neptune-core` from the same checkout, following
   [its instructions](../README.md#installing). That also installs the Rust
   toolchain and the build tools that `neptune-defi` needs.
2. From the root of the repository, run
   ```
   cargo install --locked --path neptune-defi
   ```
   This puts the four programs in `~/.cargo/bin/`.

`neptune-defi` runs the `neptune-core` executable next to its own if there is
one, and otherwise the first one on `PATH`. Build both from the same commit:
`neptune-defi` relies on the flags and JSON-RPC of the `neptune-core` it runs.

## Running

Start `neptune-defi` in place of `neptune-core`, with the same flags:
```
neptune-defi --network main --compose --guess
```
It passes every flag on to `neptune-core`, except the ones it sets itself
(`--block-notify`, `--tx-notify`, `--proposal-notify`, `--rpc-modules` and
`--unsafe-rpc`), which it refuses. It listens for plugins on `127.0.0.1:9802`;
pass `--plugin-listen <ADDR>` to use another address.

Then start the plugin in another terminal, with the same `--network` and
`--data-dir` as `neptune-defi`:
```
neptune-sofun --network main
```
It reads the plugin cookie that `neptune-defi` writes into `neptune-core`'s
data directory. If `neptune-defi` listens elsewhere, pass the same address as
`--plugin-address <ADDR>`.

`neptune-sofun --help` lists its options. `neptune-defi` has no flags of its
own besides `--plugin-listen`, so `neptune-defi --help` shows `neptune-core`'s.

## The wallet

`neptune-defi-wallet` proves its transactions itself. It runs the
`neptune-prover` next to its own executable, which is installed with
`neptune-core`, and needs about 13 GiB of memory for a transaction of one input
and about 50 GiB for one of ten.

It holds the coins of `neptune-core`'s wallet, or else those of a 24-word phrase
of your own. To use such a phrase, store its key once:
```
neptune-defi-wallet --network main --import-phrase
```
Then start the wallet while `neptune-defi` runs, with the same `--network` and
`--data-dir`:
```
neptune-defi-wallet --network main
```
It asks for the phrase's passphrase, if it has one. On its first start it reads
the whole chain; `--birthday <HEIGHT>` starts at a later block.

In another terminal, use the client:
```
neptune-defi-wallet-cli status
neptune-defi-wallet-cli balance
neptune-defi-wallet-cli receive
neptune-defi-wallet-cli send <ADDRESS> <AMOUNT>
neptune-defi-wallet-cli history
```
A 24-word phrase has several accounts. `create-account <LABEL>` creates the next
one, once the last one has received something, and `--account <NUMBER>` says which
account a command is about. The phrase alone restores them all.

`send` returns at once, and the wallet then proves the transaction, which takes
minutes, and submits it. `history` shows how far it is.

Other programs reach the wallet as the client does: by JSON-RPC on
`127.0.0.1:9803`, with the hex of the 32 bytes in `defi-wallet/.cookie`, in
`neptune-core`'s data directory, as the bearer token. `src/wallet/api.rs`
documents the methods' parameters and results.

A contract plugs into the wallet through the same interface, with
`defi_register`, `defi_utxos`, `defi_transact` and `defi_prove`. It needs no
server of its own, but may run one to describe its coins to the wallet.
