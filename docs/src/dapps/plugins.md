# Plugging into neptune-defi

A *plugin* is a program that connects to `neptune-defi` over TCP, completes a
handshake, and then exchanges JSON messages with it, one object per line. The
code is in `neptune-defi/src/plugin.rs`; the protocol version is 3.

## Where to connect

`neptune-defi` listens on `127.0.0.1:9802`, or on the loopback address that its
flag `--plugin-listen` names. It refuses addresses that other machines can
reach, so every plugin runs on the node's machine.

At every start, `neptune-defi` writes a new *plugin cookie*, 32 random bytes,
to the file `.defi-plugin-cookie`. The file is in the network's data directory,
next to `neptune-core`'s RPC cookie; on Linux, that directory is
`~/.local/share/neptune/<network>/`. Only the user who started `neptune-defi`
can read the file, so only that user's programs can be plugins.

## Handshake

```text
plugin                                            neptune-defi
   |-- hello: name, protocol, nonce, subscribe ----->|
   |<- challenge: protocol, nonce, rpc, proof -------|
   |-- proof --------------------------------------->|
   |<- welcome --------------------------------------|
   |<- notifications, requests, responses -----------|
```

Every message is a JSON object with one key, which names its kind:

```json
{"hello":{"name":"sofun","protocol":3,"nonce":"<64 hex digits>","subscribe":["block","tx"]}}
{"challenge":{"protocol":3,"nonce":"<64 hex digits>","rpc":"127.0.0.1:9797","proof":"<64 hex digits>"}}
{"proof":"<64 hex digits>"}
{"welcome":{}}
```

- `name` is the plugin's name, which other plugins use to reach it. No two
  plugins connected at once have the same name. A dapp's plugin name must be
  the dapp's name, since `neptune-defi-wallet` reaches the dapp under that name.
- `nonce` is 32 random bytes, in lowercase hex, new for every connection.
- `subscribe` lists the kinds of notification wanted: any of `block`, `tx` and
  `proposal`.
- `rpc` is where `neptune-core` serves its HTTP JSON-RPC.

A proof is the HMAC-SHA256, keyed by the cookie, of lines of text joined by
`\n`, with the nonces in lowercase hex:

| proof of | lines |
|---|---|
| `neptune-defi` | `neptune-defi`, the plugin's nonce, `neptune-defi`'s nonce, `neptune-defi`'s address and port, the `rpc` address |
| the plugin | `neptune-plugin`, the plugin's nonce, `neptune-defi`'s nonce, `neptune-defi`'s address and port |

Each side takes `neptune-defi`'s address and port from its own end of the
connection, as in `127.0.0.1:9802`. The plugin must check `neptune-defi`'s
proof before it sends its own. A program that listens in `neptune-defi`'s place
cannot make the proof, and one that forwards the handshake to `neptune-defi`
from another address is found out, since both proofs cover the address. The
cookie itself is never sent.

`neptune-defi` closes a connection that does not complete the handshake within
5 seconds, and answers a wrong protocol version, a taken name or a wrong proof
with `{"refused":"<reason>"}`. After the handshake, the messages are neither
encrypted nor authenticated, and none may be longer than 64 MiB.

## Notifications

After the welcome, `neptune-defi` sends each notification of a kind the plugin
subscribed to:

```json
{"notification":{"kind":"block","id":"<80 hex digits>"}}
```

| kind | means | id |
|---|---|---|
| `block` | a new tip | the block's hash |
| `tx` | a transaction entered the mempool | its transaction id |
| `proposal` | the node adopted a block proposal | the hash of its body |

A notification says that something happened; the plugin reads what it names
from `neptune-core`. If the plugin reads too slowly, `neptune-defi` drops the
oldest notifications for it and sends `{"lagged":<count>}`. A plugin therefore
catches up by reading the node's state, not by replaying notifications, and
does the same when it starts.

## Reading the node

`neptune-core` serves JSON-RPC 2.0 over HTTP at the `rpc` address of the
challenge, with the namespaces `node`, `network`, `chain`, `archival`,
`mempool`, `mining`, `wallet` and `personal`, and without authentication. A
dapp reads the chain there.

The namespaces `wallet` and `personal` concern `neptune-core`'s built-in
wallet, not the accounts that the user connected the dapp to. A dapp spends
those only through `neptune-defi-wallet`, which shows the user what each
transaction does.

## Requests between plugins

A plugin can send another a request, whose body is a string of the two
plugins' choosing. `neptune-defi` passes it on and gives it an id of its own:

```text
asker                     neptune-defi                  answerer
  |-- request 7, to Y ------->|                             |
  |                           |-- request 42, from X ------>|
  |                           |<- response 42 --------------|
  |<- response 7 -------------|                             |
```

```json
{"request":{"id":7,"to":"wallet","body":"..."}}
{"request":{"id":42,"from":"sofun","body":"..."}}
{"response":{"id":42,"result":"..."}}
{"response":{"id":7,"error":"..."}}
```

The asker chooses its ids. The response is an error from `neptune-defi` if no
plugin of that name is connected, or if the answerer disconnects, has 64
requests unanswered, or takes longer than 60 seconds. A plugin's name proves
nothing about who sent a request: any plugin can take any free name.
[Sessions](./sessions.md) add the proof.
