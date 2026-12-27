# The wallet's methods for dapps

A dapp calls these methods of `neptune-defi-wallet` in a
[session](./sessions.md) that it opened. Each concerns the one account of the
session's connection; no method reaches another account or the user's own
methods `defi_*`. The parameters and results are defined in
`neptune-defi/src/wallet/api.rs`.

In JSON, as in `neptune-core`'s JSON-RPC:

- an amount is a string that counts nau, 10^-30 coins;
- a digest is 80 hex digits;
- a list of field elements (`RpcBFieldElements`) is `0x` followed by 16 hex
  digits per element, at most 4 MiB;
- a coin is `{"typeScriptHash": <digest>, "state": <field elements>}`;
- a UTXO is `{"lockScriptHash": <digest>, "coins": [<coin>, ...]}`.

| method | parameters | result |
|---|---|---|
| `dapp_register` | `dapp`, `typeScripts`, `methods`, `help` | `account`, `network`, `apiVersion` |
| `dapp_receivingAddress` | none | `address` |
| `dapp_utxos` | none | a list of `id`, `coins` |
| `dapp_transact` | see below | `id`, `kernel`, `saltedInputs`, `saltedOutputs` |
| `dapp_prove` | `id`, `witnesses` | `{}` |
| `dapp_transaction` | `id` | the transaction's status |
| `dapp_cancel` | `id` | `{}` |
| `dapp_key` | `index` | `key` |
| `dapp_hashLock` | `hash`, `index` | `image` |
| `dapp_hashLockSecret` | `hash`, `index` | `secret` |

Most methods fail while `neptune-defi-wallet` has not caught up with the node.

## Registering

`dapp_register` tells `neptune-defi-wallet` three things about the dapp, for the
account of the session, and replaces what the dapp registered before:

- `typeScripts`, the hashes of the type scripts whose coins are the dapp's. A
  UTXO that carries such a coin is the dapp's to spend, and only the dapp's: the
  wallet never spends it in a transaction of its own, nor lets another dapp
  spend it. A type script that another dapp registered on the account, or one
  that `neptune-core` knows (NPT, time locks), is refused.
- `methods`, the [descriptions of the dapp's methods](./user-interface.md),
  which the user's clients offer;
- `help`, optional, what the dapp is for, in one line, which clients show on
  the dapp's screen.

`dapp` must be the name under which the user connected the dapp. The result
names the account, the network, and `apiVersion`, the version of the interface
on these pages, which is 1. The version rises with every change that a dapp
written for an earlier version may not survive, so a dapp refuses to work with
a version it does not know.

Until the dapp registers, clients show neither its methods nor its coins.
`neptune-defi-wallet` keeps a registration until the user disconnects the
dapp, also across restarts, so a dapp registers once per token: when
`neptune-defi-wallet` calls its [`dapp_connected`](./dapp-methods.md), and at
start under every account whose token it has not registered with before. It
finds its accounts by listing the token files
`defi-wallet/dapps/<account>-<dapp>`.

## Seeing the coins

`dapp_utxos` lists the UTXOs of the account that the dapp can spend now, which
are those that

- carry a coin of a type script that the dapp registered, and none of another
  dapp's;
- no time lock holds;
- no unconfirmed transaction of the wallet spends.

Each has an `id`, which names it to `dapp_transact`, and all its `coins`, NPT
among them.

`dapp_receivingAddress` gives an address of the account, at which others can
pay it. It changes once a payment to it is confirmed.

## Building a transaction

A dapp's transaction is made in two steps, so that the dapp computes the
witnesses of its type scripts from the transaction that the wallet built.

```text
dapp                                   neptune-defi-wallet           user
  |-- dapp_transact: inputs, outputs ----->|                           |
  |<- id, kernel, salted inputs/outputs ---|                           |
  |   (computes type-script witnesses)     |                           |
  |-- dapp_prove: id, witnesses ---------->|-- waits for approval ---->|
  |<- {} ----------------------------------|<- approve, with password -|
  |                                        |  proves, submits          |
  |-- dapp_transaction: id --------------->|                           |
  |<- status ------------------------------|                           |
```

`dapp_transact` takes:

- `inputs`, ids from `dapp_utxos`;
- `foreignInputs`, UTXOs that are not the account's, each with its AOCL leaf
  index, sender randomness, receiver preimage, and the encoding of the
  `LockScriptAndWitness` that unlocks it;
- `outputs`, the transaction's first outputs, in order, each one of
  - `{"to": "address", "address": ..., "coins": [...]}`, coins that go to an
    address, whose owner is notified on chain;
  - `{"to": "change", "coins": [...]}`, coins that go back to the account;
  - `{"to": "utxo", "utxo": ..., "senderRandomness": ..., "receiverDigest": ...}`,
    a UTXO that the dapp made, of which the wallet notifies no one;
- `announcements`, the messages of further announcements;
- `fee`, or none for the default;
- `note`, what the transaction is for, which the user sees as the dapp's claim.

The wallet adds NPT inputs of the account, the largest first, if the inputs do
not cover the outputs' NPT and the fee, and pays what is left over back to the
account. It does not judge what the dapp's own coins are worth: whatever the
type scripts allow can leave the account. It reserves the inputs, and answers
with the transaction's `id` and the encodings of its `TransactionKernel` and of
the `SaltedUtxos` of its inputs and of its outputs.

The dapp then sends `dapp_prove` with the encoding of a `TypeScriptAndWitness`
for every type script among the transaction's coins that `neptune-core` does
not know. The wallet runs the type scripts. If they reject the transaction, it
goes on waiting for witnesses; otherwise it waits up to 30 minutes for the
user's approval, or goes straight to proving if the user always allows the
dapp. The wallet proves the transaction itself, which takes minutes and up to
tens of GiB of memory, and submits it.

`dapp_transaction` gives the transaction's status, as `{"state": ...}` with one
of `drafted`, `waitingForApproval`, `queued`, `proving`, `submitted`,
`confirmed`, `conflicted`, `retired` and `failed`. `confirmed`, `conflicted`
and `retired` carry the deciding `block`, and `failed` the `reason`. Until a
transaction is submitted, `dapp_cancel` gives it up and frees its inputs. A
dapp sees only its own transactions.

## Keys and hash locks

`dapp_key` gives a key of the dapp's own: a digest derived from the account's
secret seed, the dapp's name and `index`. It is the same after the seed is
restored, and authorizes no spending of the account's UTXOs. A dapp derives what
it needs from it, such as the keys of its bids.

`dapp_hashLock` gives the image of the dapp's secret number `index`, which is
below 2^31, under the hash function numbered `hash`; 0 is SHA3-256.
`dapp_hashLockSecret` gives the secret itself, which opens what the dapp locked
under the image. A dapp asks for the secret only to open the lock: like every
answer, it passes through `neptune-defi` unencrypted.
