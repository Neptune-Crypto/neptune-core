# Sessions with neptune-defi-wallet

A *connection* of a dapp is the user's permission for the dapp to use the coins
of one account. A *session* is a sequence of authenticated calls in one
direction between the dapp and `neptune-defi-wallet`, carried by
[requests between plugins](./plugins.md#requests-between-plugins). The code is
in `neptune-defi/src/wallet/session.rs`.

## The token

The user connects a dapp named *D* to account *A* with
`neptune-defi-wallet-cli --account A connect D`, or from a client's Dapps
screen. A dapp's name has 1 to 64 lowercase letters, digits and hyphens.
`neptune-defi-wallet` then writes a *token*, 32 random bytes, to the file

```text
<data directory>/defi-wallet/dapps/<A>-<D>
```

and shows its path. Only the user can read the file. Both sides prove that they
know the token; it is never sent. The token is what authorizes the dapp:
whoever reads the file can act as the dapp on that account. A dapp that runs as
another user of the operating system needs a copy of the file.

Disconnecting deletes the file, and drops the dapp's transactions that were not
submitted. The dapp is not told; its next call fails.

## Opening a session and calling in it

The side that opens a session, the *asker*, makes every call in it; the other
side, the *answerer*, answers them. A dapp opens a session to call the
[wallet's methods](./wallet-methods.md). `neptune-defi-wallet` opens one to call
the [dapp's methods](./dapp-methods.md). `neptune-defi-wallet` is the plugin
named `wallet`, and the dapp the plugin named *D*.

```text
asker                                        answerer
  |-- open: dapp, account, nonce S --------------->|
  |<- nonce W, proof ------------------------------|
  |-- message: W, number n, body, proof ---------->|
  |<- message: W, number n, body, proof -----------|
```

Each arrow is the body of a request or of a response between plugins:

```json
{"open":{"dapp":"sofun","account":0,"nonce":"<S, 64 hex digits>"}}
{"nonce":"<W, 64 hex digits>","proof":"<64 hex digits>"}
{"message":{"session":"<W>","number":1,"body":"{\"method\":\"dapp_utxos\",\"params\":[]}","proof":"<64 hex digits>"}}
{"session":"<W>","number":1,"body":"{\"result\":[...]}","proof":"<64 hex digits>"}
```

- The answer to `open` comes as the response's `result`. If the answerer has no
  token for the dapp and account, the response is an `error` instead.
- `number` starts at 1 and rises with each call of the session. The answerer
  refuses a message whose number is not above the last one it accepted, so a
  message is accepted once. The answer has the number of the call it answers.
  An answerer therefore handles the calls of a session in the order in which
  they arrive, though it may answer them in any order.
- The asker's `body` is a JSON object `{"method": ..., "params": ...}`, as a
  string. The answer's `body` is `{"result": <value>}` or
  `{"error": {"code": <integer>, "message": <text>}}`, as a string. The codes
  are those of JSON-RPC: -32601 for a method that does not exist, -32602 for
  wrong parameters, -32000 for a refusal.

A proof is the HMAC-SHA256, keyed by the token, of these lines joined by `\n`,
with the nonces in lowercase hex:

- of the answer to `open`: a text, S, W, the dapp's name, the account;
- of a message: a text, S, W, n, the body.

The text names who wrote the message:

| | a dapp asks | `neptune-defi-wallet` asks |
|---|---|---|
| answer to `open` | `neptune-defi-wallet opens` | `dapp opens` |
| the asker's message | `dapp` | `neptune-defi-wallet asks` |
| the answer | `neptune-defi-wallet` | `dapp answers` |

The asker checks the proof of each answer, and the answerer that of each call.
The proofs show who wrote a message and that nobody changed it. They hide
nothing: `neptune-defi` and any program that reads the traffic on the loopback
interface see every call and every answer.

An answerer keeps the 1024 sessions opened last, and forgets older ones; an
asker whose call fails because its session was forgotten opens another. A
session has no expiry otherwise.
