# The dapp's methods

`neptune-defi-wallet` calls these methods of a dapp, in a
[session](./sessions.md) that it opens with the plugin of the dapp's name. The
account of the session is the account that the call is about. A dapp that does
not run, or does not answer `dapp_connected`, `dapp_describe` or
`dapp_constrained` within 2 seconds, is left out of what the call was for;
nothing else fails.

| method | parameters | result | when |
|---|---|---|---|
| `dapp_connected` | none | `{}` | the user connected the dapp |
| `dapp_describe` | `coins` | a text or null for each | a client shows coins |
| `dapp_constrained` | none | a list of `amount`, `what` | a client shows the balance |
| the dapp's own | as registered | as registered | the user calls one |

## dapp_connected

The user connected the dapp to the account. The dapp registers now, by calling
[`dapp_register`](./wallet-methods.md#registering) in a session of its own,
so that clients show its methods and coins at once.

## dapp_describe

`coins` lists coins of the account, grouped by type script, as
`{"typeScriptHash": ..., "states": [<field elements>, ...]}`; only those of
type scripts that the dapp registered are sent. The result has one entry for
each group, in order: a text that says what the coins are, such as
`12.5 vNPT`, or null. Clients show the text in a transaction's history and in
the summary of a transaction that waits for approval. The balance leaves out
the coins that a dapp describes, so a dapp that describes coins reports them in
`dapp_constrained`.

## dapp_constrained

`dapp_constrained` reports what the account owns through the dapp but cannot
spend as NPT now: the dapp's coins in the account's UTXOs, such as vNPT, and
what is not in those UTXOs at all, such as coins under a lock script of the
dapp. The result lists these, each as `{"amount": <nau>, "what": <text>}`,
where `what` names the coin and the condition, as in
`vNPT offered by bid 3; cancel the bid to get it back`. The balance shows them
under *constrained*, each after the dapp's name, next to the NPT that is
time-locked or beside other coins.

## The dapp's own methods

When the user calls one of the methods that the dapp registered, the client
sends the call through `neptune-defi-wallet`'s `defi_askDapp`, which passes the
method's name and parameters on unchanged. The parameters are a JSON object, keyed by
the parameters' names. The result must be what the
[description](./user-interface.md) says; a client refuses to show anything
else.

A method whose result is a *transaction* calls `dapp_transact` and `dapp_prove`
itself and answers `{"id": <digest>}`, the transaction that then waits for the
user's approval. The user approves it in the client, which shows what the
transaction does in its own words, not the dapp's.

If the user always allows the dapp, `defi_askDapp` asks the user's client for
the password before it calls any method that the dapp did not register as one
that only reads, since such a method may spend without an approval.

A call through `defi_askDapp` must be answered within 60 seconds. A dapp
answers with an error `{"code": -32000, "message": <text>}` for a request that
it understood and cannot fulfil; the user sees the message.
