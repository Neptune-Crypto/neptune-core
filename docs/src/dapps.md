# Dapps

A *dapp* is a program that implements a protocol on top of Neptune Cash, such
as vaulted NPT or SOFuN bids. `neptune-core` knows nothing of the protocol. A
dapp's coins are those of type scripts of its own, and its UTXOs may be under
lock scripts of its own. Consensus runs these scripts; only the dapp knows what
its coins mean.

A dapp works with three other programs, all on one machine:

- `neptune-defi` runs `neptune-core` and serves *plugins*: programs that
  connect to it over TCP, receive notifications of the node's events, read the
  node over its JSON-RPC, and pass requests to one another.
- `neptune-defi-wallet` is a plugin that holds the user's coins. A dapp uses the
  coins of one account once the user *connects* the dapp to that account.
- The user's *clients*, `neptune-defi-wallet-cli` and graphical wallets, talk to
  `neptune-defi-wallet` only. They show the dapp's methods and results from the
  dapp's descriptions of them, without knowing the dapp.

```text
 client ──JSON-RPC──▶ neptune-defi-wallet ◀──session──▶ dapp
                            │      (through neptune-defi) │
                            └────── plugin ─┐ ┌─ plugin ──┘
                                        neptune-defi ──▶ neptune-core
```

So a dapp is three things at once, each described on its own page:

1. a [plugin of `neptune-defi`](./dapps/plugins.md), which follows the chain and
   reaches other plugins;
2. a party to [sessions with `neptune-defi-wallet`](./dapps/sessions.md), in
   which it calls [the wallet's methods](./dapps/wallet-methods.md) on the coins
   of its account and answers [methods of its own](./dapps/dapp-methods.md);
3. a [description of its methods](./dapps/user-interface.md), from which every
   client draws the dapp's screen.

[Checklist](./dapps/checklist.md) lists in one place what a dapp must do, and
[What a dapp cannot do yet](./dapps/limits.md) what it cannot do yet.

`neptune-sofun`, in `neptune-defi/src/bin/neptune-sofun.rs`, is a dapp under the
name `sofun`: it manages vaults and bids. It is written in Rust against the
`neptune-defi` crate, which implements every protocol on these pages. A dapp in
another language implements them from these pages, except for the encodings of
transactions, as [What a dapp cannot do yet](./dapps/limits.md) explains.
