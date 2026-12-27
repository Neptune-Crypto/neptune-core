# Checklist

A dapp named *D* works with `neptune-defi` and `neptune-defi-wallet`, and gets
a screen in their clients, if it does all of the following.

**As a plugin** ([details](./plugins.md))

1. It reads the plugin cookie from `.defi-plugin-cookie` in the data directory
   of the network, and connects to `neptune-defi` under the name *D*, which has
   1 to 64 lowercase letters, digits and hyphens.
2. It checks `neptune-defi`'s proof before it sends its own.
3. It reads the chain from `neptune-core`'s JSON-RPC at the `rpc` address of the
   challenge, at start and after every `lagged`, and treats notifications as
   hints.
4. It answers every request within 60 seconds.

**Towards `neptune-defi-wallet`** ([details](./sessions.md))

5. It reads the token of each account it is connected to from
   `defi-wallet/dapps/<account>-D`, and proves knowledge of it, never sending it.
6. It checks the proof of every answer and of every call, and handles the calls
   of a session in the order in which they arrive.
7. It registers its type scripts, its methods and what it is for under every
   account it is connected to: at start, and when `dapp_connected` is called.
   It refuses an `apiVersion` it does not know.
8. It spends the account's coins only through `dapp_transact` and `dapp_prove`,
   and gives every transaction a `note` that says what it is for.

**Its own methods** ([details](./dapp-methods.md))

9. It answers `dapp_connected`, `dapp_describe` and `dapp_constrained` within
   2 seconds.
10. Each method answers exactly what its description says, and fails with code
    -32000 and a message for the user if it cannot.
11. A method that asks for no transaction is registered as one that only reads.

**Its screen** ([details](./user-interface.md))

12. Its first method that only reads and takes no parameter is the one whose
    result the user should see first.
13. A parameter that picks a row of the view, such as a bid's number, has the
    name of the row's field that holds it, so that the client fills it in.
14. A method that spends, and whose effect the parameters alone do not show,
    names a preview.
15. Amounts are of type `amount`, with the `unit` of the coin they count unless
    it is NPT, and dates of type `date`, so that clients show them in the same
    way everywhere.
16. It reports in `dapp_constrained` every coin that it describes in
    `dapp_describe`.

[What a dapp cannot do yet](./limits.md) lists what is missing.
