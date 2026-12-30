# The dapp's screen

A client draws a dapp's screen from the descriptions of the methods that the
dapp [registered](./wallet-methods.md#registering), and from nothing else: it
knows no dapp. `neptune-defi-wallet` describes its own screens the same way. The
code is in `neptune-defi/src/wallet/methods.rs` and
`neptune-defi/src/wallet/screens.rs`; `neptune-defi-wallet-cli ui` draws the
screens in a terminal.

## Describing a method

A method's description is a JSON object:

```json
{
  "name": "bid_place",
  "help": "Offer vNPT for half of a block subsidy, time-locked for three years",
  "params": [{"name": "amount", "type": "amount"}],
  "result": "transaction",
  "onlyReads": false,
  "preview": "bid_preview"
}
```

- `name` is how the method is called. Clients show it as words: an underscore
  or a dot becomes a space, and a capital letter becomes a space and the small
  letter, so `bid_place` reads "bid place" and `largestWithdrawal` "largest
  withdrawal".
- `help` says what the method does, in one line.
- `params` are the parameters, each a *field*; the method takes them as one JSON
  object.
- `result` is one of
  - `"transaction"`: the method asks for a transaction and answers
    `{"id": <digest>}`;
  - `{"record": [<field>, ...]}`: one object with these fields;
  - `{"rows": [<field>, ...]}`: a list of objects with these fields;
  - `{"curve": [<field>, ...]}`: a list of points, objects with these fields,
    in the order of the first. The first two fields are the point's horizontal
    and vertical coordinates, and are of type `percent`, `amount` or `integer`.
    A client draws a chart of the straight lines between the points, which
    need not show each point exactly, and lists the points under it.
- `onlyReads` is true if and only if the method asks for no transaction. It
  cannot be true of a method whose result is a transaction. While the user
  always allows the dapp, every other method needs the password.
- `preview`, if present, names another method of the dapp that says what this
  one would do. It must only read, take the same parameters, and answer a
  record. A client calls it with the parameters that the user typed, shows its
  answer, and calls this method only if the user confirms. A method that some
  method names as its preview is not offered by itself.
- `shown`, if present, is `"above"` or `"below"`, and says that a client calls
  the method when the screen opens and shows its result above or below the
  actions. Only a method that only reads and takes no parameter may have it.

A field is `{"name": ..., "type": ..., "optional": true|false, "unit": ...}`,
of one of these types:

| type | in JSON | the user types | the user reads |
|---|---|---|---|
| `amount` | a string of nau | coins, as `1.5` | coins, to 8 decimals |
| `address` | a string | an address, checked for the network | the address |
| `integer` | a number from 0 to 2^64 - 1 | digits | digits |
| `text` | a string | anything | the text |
| `date` | milliseconds since 1970 | cannot be typed | the date, to the minute |
| `percent` | a number: `12.5` is 12.5% | cannot be typed | the percentage, to 2 decimals |
| `hash` | 80 hex digits | hex | hex |
| `boolean` | `true` or `false` | a box to tick, which starts ticked | `true` or `false` |
| `{"rows": [<field>, ...]}` | a list of objects | the fields of each row | a table |

A list inside a row is not allowed. An optional parameter that the user leaves
empty is left out of the parameters; a parameter that is not optional must be
typed. A field of a result that is absent or null is not shown. The name of a
result's field may be a path, names joined by dots: `status.state` is the field
`state` of the object in the field `status`.

`unit`, which only an amount may have, names the coin that the amount counts,
in 1 to 8 letters and digits, such as `vNPT`. Clients show it beside the
field's name, as in "available (vNPT)". An amount without a unit counts NPT.

`neptune-defi-wallet` refuses a registration that breaks these rules or
exceeds these limits:

- at most 100 methods;
- at most 20 parameters, and 20 fields in a result, counting the fields of the
  lists inside;
- names of 1 to 64 letters, digits and underscores, no two alike among a
  dapp's methods or among the fields of one list.

## From methods to a screen

The dapp's screen is named after the dapp, says what the dapp registered as
its `help`, and lists its methods:

- the *view* is the first method shown `above`. If the dapp shows no method,
  it is the first method that only reads and takes no parameter, if there is
  one. A client calls it when the screen opens, and shows its result first. Its
  rows can be highlighted, as said below;
- the *lists* are the other methods shown `above` or `below`. A client calls
  them when the screen opens, and shows each result under the method's `help`
  as a heading: those shown `above` after the view, and those shown `below`
  after the actions, in the order registered;
- every other method is an *action*, in the order registered, except those that
  are another's preview. The user picks one, fills in its parameters, and
  starts it.

`neptune-sofun` shows its open and filled bids as the view, then the market as
a curve, both above the actions, and its cancelled and claimed bids below
them.

A client fills in some parameters for the user, who may change them:

- a parameter named `account` gets the account that the user selected;
- if the view's result is rows, a parameter with the name of a field of the row
  that the user highlighted gets that field's value. So an action with a
  parameter `bid` acts on the bid of the highlighted row of a view whose rows
  have a field `bid`.

A transaction's result is not drawn from the dapp's description: the
transaction waits under Approvals, where the client shows what it does to the
account in the wallet's words, with the dapp's `note`, and the user approves or
rejects it.

## What a client shows of the dapp's words

A client shows every text that a dapp wrote without its control characters, so
that the text cannot move the cursor or reorder the line, and cuts it at 200
characters. Such texts are `help`, `text` values, coins' descriptions, the
words of `dapp_constrained`, `note`s and errors' messages. A client shows
nothing of a result that does not match its description, and says so instead.

## On the command line

`neptune-defi-wallet-cli dapp <NAME>` lists a dapp's methods with their
parameters, and `neptune-defi-wallet-cli dapp <NAME> <METHOD> <VALUE>...` calls
one with the values in the order of the parameters, showing the preview first
if the method names one. A parameter of rows cannot be typed there.
