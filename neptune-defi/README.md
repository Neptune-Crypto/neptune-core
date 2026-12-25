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
  block it composes. It also turns NPT into vaulted NPT (vNPT) and back.
- `neptune-defi-wallet`, the wallet plugin, a daemon that serves graphical wallets
  and other clients of the user.
- `neptune-defi-wallet-cli`, its command-line client, also for the dapps connected
  to it, such as `neptune-sofun`.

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
   This puts the five programs in `~/.cargo/bin/`.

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
pass `--plugin-listen <ADDR>` to use another port or another loopback address.
Plugins run on the same machine, so it refuses an address that others can reach.

Then start the plugin in another terminal, with the same `--network` and
`--data-dir` as `neptune-defi`:
```
neptune-sofun --network main --min-offer <FRACTION>
```
It reads the plugin cookie that `neptune-defi` writes into `neptune-core`'s
data directory. If `neptune-defi` listens elsewhere, pass the same address as
`--plugin-address <ADDR>`.

A block that fills an order pays you the order's vNPT instead of the half of the
block subsidy that is time-locked for three years. `--min-offer` says how much
vNPT you want for each such NPT at least, from 0 to 1: with `--min-offer 0.7` and
a block subsidy of 128 NPT, an order is filled only if it offers at least 44.8
vNPT. Without `--min-offer`, `neptune-sofun` fills no order, and only manages
vaults.

`neptune-defi-wallet` holds that vNPT. So `neptune-sofun` fills orders only while
`neptune-defi-wallet` runs too and `sofun` is connected to it, as described under
"Vaulted NPT". The vNPT goes to account 0, or to the one that
`--composer-account <ACCOUNT>` names.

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
It asks for the phrase's password, if it has one. On its first start it reads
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

Graphical wallets reach `neptune-defi-wallet` as the client does: over TCP on
`127.0.0.1:9803`. They prove that they know the cookie in `defi-wallet/.cookie`,
in `neptune-core`'s data directory, without sending it, and then send JSON-RPC
requests, one per line. `src/wallet/client.rs` documents the connection, and
`src/wallet/api.rs` the methods' parameters and results.

A dapp is a program that implements a protocol on top of Neptune Cash, of which
`neptune-core` knows nothing. It can use the coins of one account of the wallet
once you connect it to that account.
`connect <NAME>` connects it to the account that `--account` gives, and shows the
file with the token that the dapp needs. The dapp is a plugin of `neptune-defi`,
through which it calls the methods `dapp_*` of `neptune-defi-wallet`, proving that
it knows the token without sending it. It can neither call the other methods nor
see another account. `src/wallet/session.rs` documents how. In the same way
`neptune-defi-wallet` can call the dapp, to have it describe its coins or to pass
on what you ask of it.

The wallet proves a dapp's transaction only once you approve it. `pending`
shows those that wait, `approve <ID>` approves one and `cancel <ID>` rejects it. One
not approved within 30 minutes is dropped. `always-allow <NAME>` lets a dapp
spend without approval, which can cost all the NPT of its account, and
`always-allow <NAME> --off` ends that.

If the 24-word phrase has a password, then sending, consolidating, approving and
always allowing ask for it. The client sends a proof that you typed it, never the
password itself; `src/wallet/approval.rs` documents the proof. A program that runs as your user of the operating
system can still do much harm, so run a dapp you do not trust as another user,
and connect it to an account of a 24-word phrase that holds no more than it needs.

## Vaulted NPT

Depositing NPT into a vault gives as much vNPT, which can be withdrawn from any
vault that holds enough. `neptune-sofun` does this with the coins of the wallet,
so both must run. Connect them once, for each account that is to hold vNPT:
```
neptune-defi-wallet-cli connect sofun
```
Then have it do what it offers:
```
neptune-defi-wallet-cli dapp sofun vault_deposit <AMOUNT>
neptune-defi-wallet-cli dapp sofun vault_withdraw <AMOUNT>
neptune-defi-wallet-cli dapp sofun vault_send <ADDRESS> <AMOUNT>
neptune-defi-wallet-cli dapp sofun vault_balance
```
`neptune-defi-wallet-cli dapp sofun` lists these commands, and `dapp <NAME>` those of
any other dapp connected. The first three show you the transaction and ask you to
approve it. If you always allow `sofun`, they ask for the password only, if there is
one. A withdrawal takes from one vault, so it can be of no more than the fullest
vault holds; `vault_balance` shows how much that is.

At every start `neptune-sofun` looks for the vaults on the whole chain, and
withdraws nothing until it has read it. `--scan-from <HEIGHT>` starts at a later
block, and finds no vault created and no order placed before it.

## Bids

A bid offers vNPT for half of a block's subsidy, time-locked for three years. A
composer who takes it gets the vNPT and keeps the other half of the subsidy.
`neptune-sofun` places bids for the accounts it is connected to:
```
neptune-defi-wallet-cli dapp sofun bid_place <AMOUNT>
neptune-defi-wallet-cli dapp sofun bid_list
neptune-defi-wallet-cli dapp sofun bid_cancel <BID>
neptune-defi-wallet-cli dapp sofun bid_claim <BID>
```
`bid_place` spends the account's vNPT, and deposits NPT for what is lacking.
`bid_list` shows the number of each bid, whether it is open, cancelled, filled or
claimed, and when the NPT of a filled one is released. From then on `bid_claim`
claims it. An open bid can be filled for about six months, and `bid_cancel` returns
its vNPT at any time before it is filled.

The phrase alone restores the bids. After a restore, start `neptune-sofun` without
`--scan-from`: it otherwise refuses to place a bid, since it cannot know which ones
were placed before. Do not place bids with one phrase on two machines at once: two
bids could then be alike, and one payment could take both.
