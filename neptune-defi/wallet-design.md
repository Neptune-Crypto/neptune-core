# The defi wallet, `neptune-defi-wallet`

Status: steps 1 to 12 of the implementation plan (§8) are implemented, but for
what step 12 says is missing. The code is in `neptune-wallet`,
`neptune-defi/src/chain.rs`, `neptune-defi/src/wallet/` and
`neptune-defi/src/vault/`.
Last updated: 2026-12-18.

---

## 1. What it is

`neptune-defi-wallet` is a daemon that runs alongside `neptune-core`, as a
plugin of `neptune-defi`. It holds Neptune's native currency, NPT, and the
coins of smart contracts written for `neptune-defi`, such as vaulted NPT (vNPT)
or any other defi token. It follows the chain through `neptune-defi` as every
plugin does, builds its own transactions, proves them with a single proof, and
submits them to `neptune-core` over JSON-RPC.

It reads `neptune-core` through namespaces that a node does not expose to the
internet: the archival namespace, and the unrestricted limits of `--unsafe-rpc`
(§3.3, §3.6). So it runs on the same host as `neptune-core`. It holds no user
interface of its own: graphical wallets connect to it over TCP and send it
JSON-RPC requests (§6).

Its seed is a phrase of 18 or of 24 BIP-39 words, and it is defined by two
requirements, one for each length.

1. **Backward compatibility, for 18 words.** The wallet's seed is
   `neptune-core`'s, and every key of a type that `neptune-core` knows equals
   `neptune-core`'s key of that type and index. So the phrase unlocks in this
   wallet every UTXO that it unlocks in `neptune-core`'s built-in wallet and
   that can be recovered from the phrase. UTXOs notified off-chain cannot be, by
   either wallet; this wallet imports their randomness from `neptune-core`
   (§3.1).
2. **Industry standards, for 24 words.** The phrase follows BIP-39, and its
   keys BIP-32, BIP-44 and SLIP-44. The keys that authorize spending are
   ML-DSA-44 keys, so a hardware wallet that implements BIP-32 and ML-DSA-44
   holds them and signs, without implementing Tip5, and the phrase need never
   leave it (§2.2).

`neptune-core` knows nothing of this wallet, and its own wallet keeps working
unchanged. With an 18-word phrase the two wallets hold the same keys, so
running both duplicates the per-block scanning, and both can spend the same
UTXOs: a transaction of one wallet can spend a UTXO that the other is spending
too, and then only one of the two is confirmed. `neptune-core`'s wallet refuses
a UTXO with a type script it does not know, so a vNPT UTXO under a shared key
belongs to this wallet alone.

The wallet itself knows NPT and nothing of any smart contract. The programs
that do are *dapps* (§1.1), and every dapp that uses the wallet's coins connects
to it in the same way, through `neptune-defi` (§4): `neptune-sofun`, which holds the
vaults that issue vNPT as well as SOFuN's orders, and the token dapps of third
parties.

### 1.1 Terms

- **`neptune-defi`** runs `neptune-core`, relays its notifications of blocks,
  transactions and proposals, and serves *plugins*: separate processes that
  connect to it over a TCP socket on 127.0.0.1, and open with a
  *handshake*, in which the plugin and `neptune-defi` prove to each other that
  they know a cookie that only the user can read. The cookie is never sent.
- **A dapp** is a program that implements a protocol on top of Neptune Cash, of
  which `neptune-core` knows nothing. It may connect to `neptune-defi`, to
  `neptune-defi-wallet`, or to both. If it connects to `neptune-defi`, it is a
  plugin. If the user gave it a token for an account of the wallet (§4.2), it is
  a *connected dapp*. `neptune-sofun` is both, and this wallet is a plugin but not
  a dapp. In this document a dapp is a connected dapp unless it says otherwise.
- **A smart contract** is the lock scripts and type scripts that a dapp works
  with, never the program.
- **The driver** is the part of `neptune-defi`'s library that a plugin runs to
  follow the chain. It fetches every block that `neptune-core` reports, hands
  it to the plugin, and rolls the plugin back on a reorganization.
- **The mutator set** is Neptune's accumulator of UTXOs. A transaction's output
  is an *addition record*, a commitment to the UTXO's hash (its *item*), a
  *sender randomness* and a *receiver digest*, the hash of a *receiver
  preimage* that the owner keeps. Addition records are appended to the AOCL,
  and an output's position there is its *AOCL leaf index*. Spending a UTXO
  publishes a *removal record*, which contains the UTXO's *absolute index
  set*, a function of its item, both randomnesses and its leaf index. A
  *membership proof* shows that a UTXO is in the set and unspent.
- **A transaction's backing** is one of three. A *primitive witness* holds
  every secret of the transaction and never leaves its creator. A *proof
  collection* holds four fixed proofs (removal-records integrity, which is the
  expensive one, the collection of lock scripts, kernel to outputs, and the
  collection of type scripts), one proof per input's lock script and one per
  type script; it is cheap to make but cannot be mined, nor updated to a new
  mutator set. A *single proof*
  can be mined and can be updated to a new mutator set. *Raising* turns a proof
  collection into a single proof, which takes far more memory and time. An
  *upgrader* is a node that raises other people's transactions and takes part
  of their fee, the *gobbling fee*, in return. *Merging* combines two
  transactions backed by single proofs into one.
- **The chain pipeline** is a second way to a single proof, active from
  hardfork delta on. *Forge* proves a primitive witness in one proof, which
  verifies the proofs of its lock scripts and type scripts; *Advance* brings
  such a proof to a newer mutator set; *Fix* turns it into a single proof.
- **A vault** is a UTXO that holds NPT under the vault type script, which
  anyone may spend on that script's terms. **vNPT** is the token of
  `Vault(NativeCurrency, Bearer)`: depositing NPT into a vault mints as much
  vNPT, and any holder of vNPT may withdraw as much NPT from any vault by
  burning it. Every vault is announced on chain. `sofun-design.md` describes
  both in its section "Vaults, and vaulted NPT".
- **SOFuN**, Standing Orders for Future Neptune (`sofun-design.md`), lets the
  composer of a block fill an order that offers vNPT for the composer's
  time-locked reward. A *fill* pays the composer liquid NPT and the order's
  vNPT.

## 2. Keys

The *phrase* is the mnemonic of BIP-39 words that the wallet takes as input.
The *`SecretKeyMaterial`* is `neptune-core`'s secret, which `wallet.dat` stores
and an 18-word phrase encodes. The *BIP-39 seed* is the 64 bytes that BIP-39
computes from a phrase's text and a password (§2.2). A key *authorizes
spending* if whoever holds it can spend the UTXOs under it.

The *seed manager* holds the wallet's *entropy* and derives keys from it. For
an 18-word phrase the entropy is a `WalletEntropy`, and the seed manager
derives every key, those that authorize spending included (§2.1). For a
24-word phrase the entropy is an account's *viewing entropy*, and no key the
seed manager derives from it authorizes spending; spending takes a *signing
key*, an ML-DSA-44 key pair that only the holder of the phrase can derive
(§2.2). Write `H` for `Tip5::hash_varlen`, `e` for the encoding of the entropy
as a sequence of base-field elements, and `flag_t` for the flag of key type
`t`. The key of type `t` at index `i` is built by that type's constructor
(`GenerationSpendingKey::derive_from_seed`, `SymmetricKey::from_seed`,
`EcHybridKey::from_seed`, `ViewingAddressKey::from_seed`) from the *key seed*

- `H(e ‖ flag_t ‖ i)` for receiving-address and symmetric keys;
- `H(encode(m_t) ‖ flag_t ‖ i)` with the master key `m_t = H(e ‖ flag_t)` for
  elliptic-curve hybrid and viewing keys.

These are `WalletEntropy`'s formulas. The key types that `neptune-core` does not
know take flags of their own. Those of dapps are in §4.5. The seed manager
lives in `neptune-defi`; `WalletEntropy` is not changed. The scanning and
spending code of §3 and §5, which takes keys and not entropy, runs on either.

### 2.1 Eighteen words: `neptune-core`'s seed

`neptune-core`'s phrase is 18 BIP-39 words, the length BIP-39 gives to 192 bits
of entropy. `neptune-core` uses 192 bits because its secret is an
`XFieldElement`, three base-field elements of 64 bits each:
`SecretKeyMaterial::from_phrase` reads the entropy as three little-endian
`u64`s, the phrase's *limbs*, and reduces each modulo `p = 2^64 − 2^32 + 1`.
The result is the `SecretKeyMaterial` of a `WalletEntropy`
(`neptune-wallet/src/wallet_entropy.rs`). The key types of the built-in wallet
are receiving-address, symmetric, elliptic-curve hybrid and viewing keys. No
password enters, and no BIP-32 or SLIP-44 derivation.

For these key types the seed manager calls `WalletEntropy`'s own functions, so
compatibility holds by construction and not by a second implementation. For the
others it applies the formulas above to the `SecretKeyMaterial`'s encoding.

Receiving-address key 0 receives `neptune-core`'s composer and guesser
rewards, which is why §3.1 recovers those rewards for an 18-word phrase only.

**An 18-word phrase has one account, account 0,** which is `neptune-core`'s
wallet. Further accounts would hold coins that `neptune-core` does not find from
the same phrase, against what the phrase is for. Accounts (§2.6) are BIP-44's, so
they take a 24-word phrase.

**An 18-word phrase takes no password,** as in `neptune-core`, so that it
alone restores everything.

**An 18-word phrase comes from `wallet.dat` only.** The wallet reads the
`SecretKeyMaterial` from `neptune-core`'s `wallet.dat` directly. No RPC hands
out the phrase. `neptune-defi` runs `neptune-core`, which creates a random
`wallet.dat` when there is none, so a `wallet.dat` always exists, and a second
source of the 18-word phrase could only disagree with it and leave the two
wallets holding different keys. So the wallet refuses an 18-word phrase typed
in, and names `neptune-cli import-seed-phrase`, which a user restoring an
18-word phrase runs before `neptune-core`'s first start.

**The wallet takes no Shamir shares.** A user who split an 18-word phrase with
`neptune-core`'s Shamir secret sharing (`neptune-cli shamir-share`) recombines
the shares with `neptune-cli shamir-combine`, which writes `wallet.dat` and
refuses if one exists, before `neptune-core`'s first start. A share is
itself a valid 18-word phrase, so a share imported in its place opens an empty
wallet;
the wallet warns when its first scan of a new phrase, from the birthday to the
tip, finds no UTXO.

### 2.2 Twenty-four words: the standard derivation

The standard derivation is BIP-32's, along paths that begin with BIP-44's
`44' / C'`, where `C` is Neptune's coin type in the SLIP-44 registry (§2.4).
Fix a password `pw`, optional and by default empty (§2.5), and an account
number `a`, 0 by default.

1. `seed = PBKDF2-HMAC-SHA512(phrase, "mnemonic" ‖ pw, 2048 rounds, 64 bytes)`,
   the BIP-39 seed. A phrase typed in is first lowercased and its words joined
   by single spaces; then the phrase and `pw` are normalized to NFKD, as BIP-39
   requires, so a password with non-ASCII characters gives the seed a
   hardware wallet gives.
2. `(k_0, c_0)` is `HMAC-SHA512("Bitcoin seed", seed)`, split into two halves
   of 32 bytes, BIP-32's master key and chain code.
3. The *node* at a path is the pair `(k, c)` reached from `(k_0, c_0)` by
   BIP-32's hardened child for each index `j` of the path, where `'` marks a
   hardened index: `I = HMAC-SHA512(c, 0x00 ‖ ser256(k) ‖ ser32(j + 2^31))`,
   split into halves `IL` and `IR`, and the child is
   `(parse256(IL) + k mod n, IR)`, with `n` the order of secp256k1. If
   `parse256(IL) ≥ n` or the child key is 0, which happens with probability
   below 2^-127, the wallet reports an error.

Three kinds of secret are derived for account `a`.

- The *signing key* at index `i` is the ML-DSA-44 key pair
  `ML-DSA.KeyGen_internal(ξ)` of FIPS 204, where `ξ = ser256(k)` for `k` the
  key of the node `m/44'/C'/a'/0'/i'`.
- The *viewing node* of account `a` is the node `m/44'/C'/a'/1'`. With `k` its
  key, let `b_0 … b_31` be the bytes of `ser256(k)`, and `l_m` the
  little-endian `u32` of `b_{4m} … b_{4m+3}`, for `m` from 0 to 7. The
  account's *viewing entropy* is `H(l_0, …, l_7)`, a `Digest` of five
  base-field elements.
- The *hash-lock secret* at index `j` for a hash function `F` and a purpose
  string `P` is `ser256(k)` for `k` the key of the node
  `m/44'/C'/a'/2'/h'/enc(P)/j'`. Here `h` is `F`'s code, and `enc(P)` is the
  sequence of hardened components that encode `P`: the length of `P` in UTF-8
  bytes, then those bytes in groups of three, each group read as a big-endian
  integer, the last group padded with zero bytes. A lock script that asks for
  the secret holds a commitment to `F(secret)`; for SHA3-256 the commitment is
  `H(SHA3-256(secret))`, with the 32 bytes of the image read as eight
  little-endian `u32`s.

**A hash-lock secret belongs to one hash function and one purpose.** A path is
the sequence of its indices, and `enc` is injective because the length comes
first, so distinct pairs `(h, P)` give distinct paths, and BIP-32 gives distinct
paths independent keys. A dapp names its purpose and its hash function, and
the hardware wallet derives secrets for that pair and no other: SOFuN's purpose
is `"sofun"`, and a token whose scripts hash with BLAKE3 names its own purpose
and BLAKE3's code. Two dapps, or one dapp under two hash functions,
never share a secret, and none needs a registry beyond the codes below, since
a purpose is a string a dapp picks. The codes are those of the hash
functions a hardware wallet computes, and are assigned here:

| code `h` | hash function |
|---|---|
| 0 | SHA3-256 |
| 1 | SHA-256 |
| 2 | BLAKE3 |

A dapp whose script asks for a preimage, such as the SOFuN order's cancel
path and reward (`sofun-design.md`), takes its secret from here, since a
preimage the seed manager derived would be one the wallet holds. SHA3-256 costs
about 101,000 cycles in Triton VM, a tenth of an ML-DSA-44 verification. SOFuN
uses SHA3-256 until tasm-lib implements SHA-256, and code 1 then; the purpose
stays `"sofun"`, and the secrets change with the code.

The path of SOFuN's secrets has depth 9 below `m`: `"sofun"` is five bytes, so
`enc("sofun")` is three components. Whether every hardware wallet takes paths
that deep is open (§9).

**The seed manager derives no key that authorizes spending.** From the viewing
entropy it derives, by the formulas of §2, what receiving and recognizing UTXOs
takes: notification keys, receiver preimages and receiver identifiers. A
24-word account has receiving-address and viewing-address keys in their
*ML-DSA variant* only. The variant of a key is derived as the key is, except
that its lock script is the *ML-DSA-44 lock script* of the signing key at the
same index. That lock script takes the transaction kernel's MAST hash as public
input and an ML-DSA-44 signature on it, with the public key, as secret input.
The signed message is the MAST hash's five elements in order, each as eight
little-endian bytes, and the context string is empty. The program holds the
digest of the public key's expansion, as tasm-lib's ML-DSA-44 verification
defines it, and halts if and only if the public key has that digest and the
signature verifies. Its proof shows that a valid signature exists, and reveals
neither the signature nor the public key. Measured, the lock script is 971,574
cycles and a program of 140,300 words, at padded height 2^20.
The unlock-key preimage that the variant's constructor still computes
authorizes nothing, since the variant's lock script does not ask for it. So the
viewing entropy receives and recognizes UTXOs, and only a signing key spends
them.

**A hardware wallet holds the phrase, and the wallet never sees it.** The
hardware wallet derives the viewing node and the signing keys with BIP-32 and
ML-DSA-44, which take HMAC-SHA512, SHAKE and arithmetic modulo ML-DSA's prime
`q = 8380417`, and neither Tip5 nor arithmetic modulo `p`. It hands the wallet
the viewing node, the public keys of the signing keys and the images of the
hash-lock secrets, signs the kernel MAST hashes the wallet hands it, and reveals
a hash-lock secret when the user spends what it locks. The wallet puts the
public key into the lock script and the signature into the proof, and never
holds a signing key.

**The hardware wallet signs blind.** It computes no MAST hash, since that takes
Tip5, so it cannot check that the hash it signs commits to the outputs the
user approved, and a compromised host can have it sign another transaction. A
hardware wallet that implements the kernel's MAST hash can make that check
without changing any key.

**A phrase can also be typed into the wallet,** which then derives both kinds
of key itself, the same keys a hardware wallet derives. Nothing requires this;
a user who has a hardware wallet keeps the phrase on it.

**BIP-32 is chosen over trees of the SLIP-10 kind.** Every hardware wallet
implements BIP-32, and it comes with published test vectors and audited
implementations, against which steps 1 to 3 are checked. It also puts
Neptune's keys under the same root as the user's other coins. The cost is
BIP-32's addition modulo `n` and its error case, and that the key of a node on
these paths is also a valid secp256k1 key, which nothing under coin type `C`
uses. The alternatives were the pattern of SLIP-10, an HMAC-SHA512 tree under a
master string of the scheme's own whose child key is `IL` itself, as Quantus
Network derives ML-DSA keys under `"Dilithium seed"`, and a derivation of
Neptune's own, which no other implementation would share.

**Every index is hardened.** ML-DSA rounds its public keys, so no child public
key follows from a parent public key, and hardened derivation needs none. In
BIP-44 the last two components select the change chain and the address index
and are not hardened; here the component after the account selects the kind of
secret, `0'` for signing keys, `1'` for the viewing node and `2'` for hash-lock
secrets. A signing key's index follows directly, and a hash-lock secret's
follows the hash function and the purpose.

§2.6 says which accounts the wallet has.

The viewing entropy is a `Digest` and not a `SecretKeyMaterial` so that it
keeps the node's 256 bits: a `SecretKeyMaterial` holds about 192 (§2.5).

**A 24-word phrase takes an optional password**, as BIP-39 allows and as
hardware wallets offer. The keys depend on the password. A hardware wallet
handles its password itself. A wallet into which the phrase was typed asks
for the password at every start, and never stores it. Every string is a
valid password and gives a valid BIP-39 seed, and nothing in the phrase
records which one was used, so a mistyped password would silently open empty
accounts. The wallet's key file (§3.5) prevents that: it is encrypted under the
password, so a wrong password fails to decrypt it and is refused. When the
phrase is first typed in, the wallet asks for the password twice. A 24-word
phrase comes from the user.

### 2.3 Which keys it hands out

The wallet hands out receiving addresses to receive payments from others, and
pays change to viewing-address keys, as `neptune-core` does; it never hands out
a symmetric key. For a 24-word phrase these are the ML-DSA variants (§2.2).

**Only `neptune-defi` knows a lock-script-hash address,** the address of a
receiving-address key's ML-DSA variant. A receiving address carries the
post-image of a hash lock, from which a sender builds the lock script and
hashes it. A lock-script-hash address carries the lock script hash itself,
and is otherwise a receiving address: a sender pays to it as to one, but
copies the lock script hash instead of deriving it. The format is agnostic to
the lock script, and to whether a signature scheme stands behind it; the
sender can check neither, as it cannot check that a receiving address's
receiver holds the hash lock's preimage. It is defined in `neptune-defi`, and
`neptune-wallet`'s address types are not changed. Until other wallets know
the format, they cannot pay a 24-word account. A viewing-address key's
variant has no address: the wallet pays change to it and hands it out to no
one.

**A lock-script-hash address is a bech32m string.** Its human-readable part
is `nolsa`, Neptune Oxfoi-lattice lock-script address, with the network's
character appended as `neptune-wallet` appends it to `nolga`. Its payload is a
version byte, 0, followed by the receiver identifier, the encryption key, the
receiver post-image and the lock script hash as bincode serializes them:
2,169 bytes, about 3,480 characters. Every address has exactly one string. A
string is refused unless encoding the address it decodes to gives back its
payload, which refuses trailing bytes and field elements that are not
reduced: `BFieldElement` deserializes a `u64` and reduces it modulo `p`.

With an 18-word phrase these are `neptune-core`'s keys too, and each wallet
advances its own index, so the two wallets can hand out the same address. A
payment to it reaches both wallets, and is spendable by both; what it costs is
that two payers of one address are linked on chain.

### 2.4 The coin type

`C` is 1031. The SLIP-44 registry (`satoshilabs/slips/slip-0044.md`) assigns it
to Neptune, with the symbol NPT, since
[PR #2064](https://github.com/satoshilabs/slips/pull/2064) was merged on
2026-11-19. It is defined in one place and never changes, since every key and
secret of a 24-word phrase depends on it. This wallet uses BIP-44's first two
components, hardens every component, and selects the kind of secret with the
component after the account (§2.2).

### 2.5 Phrase lengths

The wallet accepts a phrase of 18 or of 24 BIP-39 words.

- A **24-word phrase** is the standard one. It has the standard derivation
  and an optional password (§2.2). Its 256 bits of entropy fit no
  `SecretKeyMaterial`, so no `neptune-core` wallet has it.
- An **18-word phrase** exists for legacy use. It is the phrase of a
  `neptune-core` wallet, its entropy is that wallet's `WalletEntropy` (§2.1),
  and requirement 1 holds for it.

The 24-word phrase follows BIP-39, BIP-32, BIP-44 and SLIP-44, and its signing
keys are ML-DSA-44 keys, so that a hardware wallet that implements BIP-32 and
ML-DSA-44 holds Neptune's coins under coin type `C`, from the same seed from
which it derives BTC, ETH and other coins, without implementing Tip5 (§2.2).
Every step of §2.2 is specified to the byte for that reason.

The wallet says of a 24-word phrase, when it is typed in, that `neptune-core`
cannot open it. It refuses a typed 18-word phrase (§2.1) and every other
length. A 12-word phrase carries 128 bits, which Grover's algorithm searches in
about 2^64 steps.

A 24-word phrase is the one most holders of other coins already have, and the
one SLIP-44 serves: with it, an existing phrase holds Neptune's defi coins under
coin type `C` next to its other coins. Typing such a phrase into this wallet,
which is software, exposes every coin under it, on every chain, to whatever can
read this wallet's memory and files; a phrase that guards coins on a hardware
wallet is safer left there, and the wallet needs only the viewing node and the
signatures from it. And a 24-word phrase carries 256 bits, the usual width for
128 bits of security against a quantum computer; 192 bits give about 96.

### 2.6 Accounts

A 24-word phrase has several accounts, and an 18-word phrase has account 0 only
(§2.1). An *account* is a number `a` from 0, with an entropy of its own (§2.2), and
so with keys, UTXOs and transactions of its own. Every transaction spends the
UTXOs of one account, and its change goes to the same account. A payment from one
account to another is an ordinary send, and links the two on chain.

An account *has a history* if a UTXO was found under one of its keys. For a
24-word phrase the wallet has the accounts from 0 to `n`, where `n` is the larger of

- one more than the highest account that has a history, and
- the highest account that the user created.

The user may create account `a + 1` only if account `a` has a history. The wallet
scans all the accounts it has. So restoring a phrase finds every account with a
history in one pass: account `a + 1` received nothing before account `a` did,
because it was not created before. The exception is a reorganization that undoes
account `a`'s first UTXO after account `a + 1` was paid; a rescan from the
birthday after the restore finds what that missed.

The wallet shows the accounts that the user created and those with a history. An
account has a *label*, a text that the user gives it.

A restored wallet recovers every account's funds from the phrase and the chain,
except those notified off-chain (§3.1). What is kept only in the state may be
lost: labels, the records of transactions sent, and connections with their
settings (§4.2).

Accounts separate coins, so that a dapp reaches only those of the account it
was connected to (§4). They are not needed for unlinkable addresses, since every
account has as many as it needs.

A hardware wallet hands out one viewing node per account, so creating an account
asks for the device.

## 3. What the wallet tracks

### 3.1 UTXOs it can spend

The wallet finds the UTXOs that `neptune-core`'s wallet finds when it recovers
from a phrase:

- UTXOs announced on chain to a key whose index is at most the highest index
  at which a UTXO has been found, plus a look-ahead of future keys
  (`ScanModeConfiguration::num_future_keys`, 25 by default);
- for an 18-word phrase, the guesser-fee UTXOs of blocks that `neptune-core`
  guessed;
- for an 18-word phrase, the composer-reward UTXOs of blocks that
  `neptune-core` composed, which carry no notification and are found by
  computing them again from the guesser fraction the composer used
  (`ScanModeConfiguration::maybe_guesser_fraction`).

The last two need more of a block than the transaction: its height and
timestamp, its guesser receiver data, which says who guessed it, and the
guesser's UTXOs. The driver's `ObservedBlock` carries these. The guesser's
UTXOs follow the transaction's outputs in the AOCL, so their leaf indices
follow from the number of outputs; their sender randomness is the block's
hash. `neptune-wallet`'s scanning functions take these parts rather than a
whole block, so that both wallets call them. The guesser fraction is the
wallet's `--guesser-fraction` option (§6), as it is in `neptune-core`'s
recovery.

For an account of a 24-word phrase, the wallet finds the UTXOs announced to
the ML-DSA variants of its receiving-address and viewing-address keys (§2.2).
A variant decrypts and recognizes as its key does, but accepts a UTXO only if
the UTXO is locked by the variant's lock script, the signing key's at the
same index; a UTXO locked by the key's own hash lock is not the account's,
since nothing it holds spends it. `neptune-wallet`'s announcement scan takes,
with each key, the lock script hash it accepts, for that. The signing keys'
public keys come from the stored node `m/44'/C'` for a phrase typed in, and
from the hardware wallet otherwise (§9). Such an account composes no block,
and no node can be told to pay it a guesser's reward, since a node takes an
address of its own kind, so the wallet looks for neither reward.

This logic lives in `neptune-core`'s `wallet_state.rs`. The library of
`neptune-defi` depends on no part of the node, so the logic moves to
`neptune-wallet`, unchanged in behaviour, and both wallets call it there.

UTXOs notified off-chain cannot be recovered from a phrase by either wallet.
`neptune-core` keeps their randomness in `incoming_randomness.dat`; this wallet
imports that file on request.

The wallet keeps every UTXO paid to its keys, whatever coins it carries (§3.4),
unless a coin of `NativeCurrency` or `TimeLock` in it has an invalid state, since
no one can spend that UTXO.

### 3.2 Spends

A UTXO is spent when a block's removal records contain its absolute index set.
The driver reports every block's removal records, so the wallet checks each
tracked UTXO against them, as the SOFuN order book does for orders.

### 3.3 Membership proofs

The wallet stores, for each UTXO, its AOCL leaf index, its item, its sender
randomness and its receiver preimage, and no membership proof. When it spends
the UTXO, it computes the UTXO's absolute index set from these and restores the
membership proof with `wallet_restoreMembershipProof`, as the SOFuN plugin does
for an order. So a block costs the wallet a scan and no proof updates.
`wallet_restoreMembershipProof` reads `neptune-core`'s archival mutator set,
so spending requires an archival node. One request restores at most 256
membership proofs over the restricted RPC and at most 1,000 over the
unrestricted one, so the wallet batches its requests by that limit.

### 3.4 Coins of connected dapps

A connected dapp (§4) registers its type scripts. The
wallet then tracks UTXOs under its own keys that carry their coins as it tracks
NPT: it finds them, notices when they are spent, and spends them. What the
coins mean is the dapp's. A UTXO that carries a coin of no registered type
script is kept and reported, not spent, so that registering its dapp later
makes it spendable without a rescan. The wallet reports such a coin by its type
script hash and its state. It spends a UTXO with a dapp's coin only when the
dapp asks for it, so it counts the NPT in such a UTXO apart from the NPT that
a send can take.

### 3.5 State

The wallet persists its UTXOs, the highest index at which a UTXO
has been found, its unconfirmed transactions, and the block it has applied, in
its own directory, `defi-wallet` in `neptune-core`'s data directory for the
network, which only the user may enter. One daemon at a time uses the directory,
which a lock on a file in it ensures. The wallet finds `wallet.dat` in
`neptune-core`'s data directory for the same network
(`DataDirectory::wallet_directory_path`). UTXOs and indices are kept per
account and key type.

An 18-word phrase is read from `wallet.dat` at every start (§2.1). A 24-word
phrase is not stored. For a phrase typed in, the wallet stores instead the
BIP-32 node `m/44'/C'`, the coin type's key and chain code, computed by steps 1
to 3 of §2.2 when the phrase is typed in; every account is a hardened child of
it. A 24-word phrase usually guards coins on other chains too, and hardened
derivation cannot be reversed, so a stolen file exposes Neptune's coins and no
others. The wallet therefore cannot show the phrase again; the user's written
copy is the backup. For a hardware wallet, the wallet stores the viewing node
of account 0, which the hardware wallet hands it; the public keys of the
signing keys it can ask for again.

The node is kept in the *key file*, a file of its own in the wallet's
directory, never in `wallet.dat`, readable only by the user, as `wallet.dat`
is. Without a password, the key file holds the node in plaintext. With one,
it holds the node encrypted with AES-256-GCM under a key derived from the
password and a random 16-byte salt by PBKDF2-HMAC-SHA512 with 210,000
rounds. This key
derivation takes the password alone; it is separate from the BIP-39 seed's,
which salts with the password. A hardware wallet's password never reaches
the wallet, so its viewing node is kept in plaintext; it authorizes no
spending. The file is, byte for byte:

- a version byte, 1;
- a flag byte, 0 for plaintext and 1 for encrypted;
- a content byte, 0 for the node `m/44'/C'` and 1 for the viewing node of
  account 0;
- if encrypted, the 16-byte salt and a random 12-byte nonce;
- the node's 32-byte key followed by its 32-byte chain code, or their
  AES-256-GCM ciphertext and 16-byte tag, with the version, flag, content and
  salt bytes as associated data.

The phrase, the password, the BIP-39 seed, every BIP-32 node, the stored
one included, the signing keys and the viewing entropy are zeroized when
dropped, as `WalletEntropy`'s secret is.

The state of all accounts is kept in one *state file*, readable only by the user,
since one driver follows the chain for all of them and rolls them back together.
The file's name ends in a hash of account 0's entropy, under a flag that no key
type has, so a phrase never reads another one's state, such as after `wallet.dat`
was replaced, and the name cannot be linked to a UTXO. The file holds, per
account, its label, UTXOs, transactions and indices, and the dapps connected
to it (§4.2) with the hashes of their tokens. It shows the balances and which
transactions spend the UTXOs, and for
an 18-word phrase it holds the receiver preimages that unlock guesser-fee
UTXOs, so it is encrypted whenever the key file is. It is, byte for byte:

- a version byte, 2; version 1 held one account, and is read as account 0;
- a flag byte, 0 for plaintext and 1 for encrypted;
- if encrypted, a random 12-byte nonce;
- the state as JSON, or its AES-256-GCM ciphertext and 16-byte tag, with the
  version and flag bytes as associated data.

The state is saved after every block, so its key is not derived from the
password by PBKDF2 each time. It is the first 32 bytes of HMAC-SHA512, under
the key of the node in the key file, of the label `neptune-defi wallet state`.
The wallet decrypts the key file at start, so the state key costs no further
prompt. A state file is read only under the key it was written with, and an
encrypted one is refused without a key, as a plaintext one is with one.

The wallet's state rolls back with the driver on a reorganization. A wallet
created from a phrase scans from a *birthday*, a height the user gives, by
default the genesis block.

### 3.6 Catching up

The driver applies the blocks it is notified of, and remembers at most `depth`
of them, so by itself it neither scans from a birthday nor resumes after a
restart. Two additions to it do. `Driver::resume(state, applied, depth)`
restores a driver from the blocks the plugin saved, and
`Driver::catch_up(birthday, chain)` applies every block from the child of the
block applied last, or from the birthday if none was, to the tip, oldest
first, and then follows the tip as a lag notice does. `Chain` gains
`blocks(from, to)`, backed by `wallet_getBlocks`, which `catch_up` asks for
100 blocks at a time. A block whose parent is not the block applied last is
followed as a notification of it is, so a reorganization before or during the
catch-up rolls the state back. `wallet_getBlocks` gives no genesis block, so
`Chain::blocks` reads it alone, by its digest. The wallet catches up from its
birthday on its first start and from the block it applied last on every later
one.

Catching up reads every block, not only those the UTXO index points to.
`ChainState::apply` takes a child of the block the state reflects, and a
driver hands over to notifications only if the tip descends from a block it
remembers; blocks picked from the index have gaps between them, so neither
holds. The guesser's and the composer's rewards carry no announcement, so
finding them reads every block anyway. Catching up therefore needs no
`--utxo-index`. It downloads every block's kernel without its proof; if that
proves slow, the index can choose which kernels to read in full, measured
first.

## 4. Dapps that connect to the wallet

Every dapp is a process of its own, as `neptune-sofun` is. It is a plugin of
`neptune-defi`, through which it reaches `neptune-defi-wallet` (§7) and may
follow the chain. `neptune-sofun` is the first: it holds
vaults (§4.7) and SOFuN's orders. The token dapps of third parties connect
in the same way. The wallet holds their coins and keys and proves and submits their
transactions; the dapp knows what its coins mean, and what its transactions
must contain. Placing a SOFuN order, for instance, deposits NPT for the vNPT the
order offers, and the order's secrets are the dapp's own (§4.5). Without a
defi wallet there are no SOFuN trades.

### 4.1 Two kinds of caller

The *user's client*, such as a graphical wallet, connects to the port of
`neptune-defi-wallet`, proves that it knows the cookie of `neptune-defi-wallet`
(§6), and calls the methods of the namespace `defi`. A *dapp* opens a session through `neptune-defi` (§4.2), proves that it
knows a token of its own, and calls the methods of the namespace `dapp`. Neither
credential opens the other namespace. §6 lists the methods.

### 4.2 Connections

A *connection* is a triple of a dapp's name, an account, and a random 32-byte
token. A token belongs to one connection, so every call made under it concerns
that dapp in that account, and no other.

Only the user's client makes a connection, with `defi_connect`. The wallet writes
the token to the file `dapps/<account>-<name>` in its directory, readable only
by the user, and returns the path. A dapp reads that file; if there is none,
it tells the user the command that connects it. A dapp therefore never asks to
be connected, and nothing but the user's client can open one. `defi_disconnect`
ends a connection, deletes the file, and drops the connection's transactions that
were not submitted. Connections outlive a restart.

A *session* is what a dapp calls the methods in. The token is never sent. The
dapp opens a session with its name, the account and a nonce, and
`neptune-defi-wallet` answers with a nonce of its own and a proof that it knows
the token. From then on every message, in either direction, carries an HMAC under
the token over both nonces, the direction, a number and the message. The dapp's
numbers rise, and an answer has the number of the call it answers. So no other
plugin can call in the dapp's place, repeat or change a call, or answer in the
place of `neptune-defi-wallet`, for instance with an address of its own, whatever
name it takes. A session ends when either program stops or the user disconnects the
dapp. `src/wallet/session.rs` documents the messages.

`neptune-defi-wallet` can call a dapp too, and then it opens the session, with
the plugin that has the dapp's name. The proofs are the same but for the texts that
say who wrote the message, so nothing said in a session of one kind passes in one
of the other. It does this for `dapp_describe`, and for `defi_askDapp`, with which
the user's client calls a method of the dapp's own, such as `vault_deposit`:

```
  the user's client   neptune-defi-wallet       neptune-sofun
     |-- defi_askDapp ------->|                      |
     |   sofun, account 0,    |-- vault_deposit ---->|
     |   vault_deposit, 5 NPT |<- dapp_transact -----|
     |                        |-- the draft -------->|
     |                        |<- dapp_prove --------|
     |                        |-- accepted --------->|
     |<- the transaction's id |<- its id ------------|
     |-- approval (§4.4) ---->|                      |
```

`neptune-defi` passes the messages between the last two on. So a dapp needs no port
and no credential besides its token, and a client reaches all dapps over its one
connection. A dapp that is not running, or that does not answer within 60 seconds,
yields an error.

The name is the one the dapp's documentation gives, of lowercase letters,
digits and hyphens. Keys are derived from it (§4.5), so a dapp connected under
another name would not find its own orders after a restore. `dapp_register`
therefore states the dapp's name, and the wallet refuses it under a
connection of another name. Connections are not derived from the phrase; after a
restore the user connects the dapps again, and the keys are the same.

With `dapp_register` a dapp also names its type scripts. Within an account
a type script belongs to the one dapp that registered it first, until that one
is disconnected.

It also describes its own methods, the ones for `defi_askDapp`. A description is
the method's name, one line of help, its parameters, its result, and whether it
only reads. A parameter has a name and one of four types: amount, address, integer
or text. A result is a transaction that the dapp asked for, or a list of rows whose
fields have these types too. From `defi_connections` a client gets the descriptions,
so it offers the operations of a dapp it knows nothing about:

```
neptune-defi-wallet-cli dapp sofun                     lists the commands
neptune-defi-wallet-cli dapp sofun vault_deposit 5
```

If the result is a transaction that waits for approval, the client goes on as
`approve` does: it shows what `neptune-defi-wallet` computed of it, and asks for the
password.

A description is the dapp's claim. `neptune-defi-wallet` refuses to register one that
a client could not offer: a name with anything but letters, digits and underscores,
a name that is there twice, more than 100 methods or 20 parameters, or a method that
returns a transaction and claims to only read. It removes control characters from
the help and cuts it to 200 characters. `src/wallet/methods.rs` documents the types.

A dapp registers when it starts. When the user connects a dapp that already runs,
`neptune-defi-wallet` calls the dapp's method `dapp_connected`, and the dapp then
registers.

### 4.3 A dapp's transaction

Every transaction with a dapp's coins is asked for by that dapp, sends
included, so the wallet never asks a dapp for a witness. A dapp's
transaction goes through four steps.

1. **Draft.** The dapp names inputs and outputs in `dapp_transact`. The
   wallet adds NPT inputs from the connection's account, NPT change and the fee,
   reserves the inputs, and returns the kernel and the salted UTXOs.
2. **Witnesses.** The dapp computes the witnesses of its type scripts from
   these and hands them in with `dapp_prove`. The wallet validates the
   transaction.
3. **Approval.** The user's client shows the transaction, and the user approves or
   rejects it, unless the user always allows this connection (§4.4).
4. **Proof.** The wallet proves and submits it, as it does a send.

A dapp's transaction that is not approved within 30 minutes of its draft is
dropped, and its inputs are available again. So a dapp that stops halfway
holds no coins for long. The limit also leaves at least 85 of the 115 minutes
after which a node no longer admits the transaction (§5.1) for proving it.

The wallet refuses a dapp's transaction that has a coin of a type script that
the dapp did not register in this account, since it could not tell whether the
coin is lost. It does not check that the dapp's own coins are kept; the
approval shows those that leave.

A dapp's coins cannot be spent while it is not running. The wallet asks a dapp to
describe its coins, as in "12.5 vNPT", with the method `dapp_describe` (§4.2). If the
dapp does not answer within two seconds, the wallet shows the coins' states.

### 4.4 Approval

**No transaction of a dapp is proven unless the user approved it, or always
allows the connection it came from.**
A transaction that the user's client asks for itself, with `defi_send` or
`defi_consolidate`, needs no second approval, but takes the password as an
approval does.

The wallet computes what the user is shown from the transaction, not from what the
dapp says about it:

- the dapp and the account;
- the fee;
- the *net NPT*, the NPT of the account's inputs less that of the outputs that
  return to the account, so that it includes the fee; it is negative if the
  account gains, as in a withdrawal. Of either, only the NPT counts that the
  wallet can spend by itself at once, so neither what is time-locked nor what
  shares a UTXO with other coins;
- for each other type script, the account's coins that are spent and those that
  return;
- every output: its coins, its release date if it is time-locked, whether it
  returns to the account and, if the wallet made it from an address, the address;
- the inputs that are not the account's.

An output *returns to the account* if and only if the account's scanner finds it
from the transaction's announcements, as it will once the transaction is
confirmed. An output that is locked under a key of the account, but of which no
announcement notifies it, does not return.

Two further texts come from the dapp, and are shown as its claims: the
descriptions of its coins, and a note in which it says what the transaction is
for. The wallet removes control characters and those that reorder text from
both, and cuts them to 200 characters, so that neither passes for the wallet's own
output.

**An approval names the kernel's MAST hash,** besides the transaction's id. The id
commits to the inputs and the announcements but not to the outputs, so without the
hash a dapp could cancel a transaction that the user is reading and draft
another one with the same id. The MAST hash commits to the whole kernel, and the
kernel to every output. The wallet refuses an approval whose hash is not that of
the waiting transaction.

**Approving takes the password** under which the key file is encrypted (§3.5),
and so do `defi_send` and `defi_consolidate`, so that the cookie alone spends nothing.
The password itself is never sent: the request carries a proof that the user typed
it (§6). If the key file is not encrypted, or the phrase is neptune-core's 18-word phrase, there is no
password to ask for. Rejecting takes none.

**Always allowing** is a setting of a connection, and so of one dapp in one
account. It is off when the connection is made. Only the user's client can change
it, with `defi_alwaysAllow`, and no method of the namespace `dapp` reads or
changes it. Turning it on takes the password, as an approval does, and turning it
off does not. While it is on, a transaction of the connection is proven as soon as
its witnesses are valid, and the history shows it as any other. It has no limit on
the amount: the dapp can spend all the NPT of its account. Turning it on
approves none of the transactions that already wait. It is kept in the state, so
it outlives a restart, and is off after a restore.

While a dapp is always allowed, `defi_askDapp` (§4.2) takes the password too.
Otherwise whoever has the cookie could have the dapp spend. The exceptions are the
methods that the dapp described in `dapp_register` as only reading, such as
`vault_balance`: `neptune-defi-wallet` cannot tell by itself which methods those
are. A dapp that describes none so is safe, but its user types the password more often.

### 4.5 Secrets

A dapp gets no key that the wallet's UTXOs are locked under, no entropy and no
phrase. It gets secrets of its own, from the entropy `e` of the connection's
account and the connection's name `P`. `enc(P)` is the encoding of §2.2, the length
of `P` followed by its bytes in groups of three, as base-field elements.

- The *dapp key* at index `i` is the `Digest`
  `H(e ‖ flag_dapp ‖ enc(P) ‖ i)`, where `flag_dapp` is one flag for all
  dapps, which no key type has. A dapp derives from it what is its own,
  such as the randomness of an order and the receiver preimage of its reward.
- The *hash-lock secret* at index `j` for a hash function with code `h` is 32
  bytes. For a 24-word phrase it is that of §2.2. For an 18-word phrase it is the
  first 32 bytes of `H(e ‖ flag_hash_lock ‖ h ‖ enc(P) ‖ j)`, its elements as
  little-endian `u64`s.

The encoding is injective and `H` is one-way and collision resistant, so a
dapp's secrets reveal nothing about those of another dapp, of another
account, or about the wallet's keys. The dapp key authorizes nothing in the
wallet. A hash-lock secret opens what the dapp locked under it. A dapp asks
for the image of the secret to make the lock, and for the secret itself only to
open it; a hardware wallet reveals the secret then.

For an 18-word phrase too, a hash-lock secret does not follow from the dapp
key, so a dapp that leaks an order's key does not leak the power to cancel the
order.

A session proves who wrote each message but does not encrypt it (§4.2), and
`neptune-defi` passes a dapp's messages on. So `neptune-defi` can read the secrets
that a dapp asks for, and whoever reads a hash-lock secret can open what is locked
under it: for SOFuN, take an order's vNPT or its reward. This is accepted, since
`neptune-defi` listens for plugins on a loopback address only, so that all these
programs run on one machine (§4.6).

The dapp keeps count of its indices. After a restore it derives its secrets in
order and looks for them on the chain, up to a lookahead past the last one found.

### 4.6 What this protects against

A dapp that keeps to the interface can neither spend without the user's
approval, unless the user always allows it, nor see another account. It learns its own coins, its account's receiving
address, and the inputs and outputs of its own transactions, which include the
amounts of the NPT inputs that the wallet adds.

Messages between plugins are not encrypted. The operating system keeps other
users from capturing them, and a program that runs as the same user can read the
dapps' tokens anyway, so encrypting them would protect from neither.

These limits bind a program only if it cannot get around the interface, and one
that runs as the same user of the operating system can, in two ways.

- It can read the user's files, the cookie of `neptune-defi-wallet` and an 18-word phrase's
  `wallet.dat` among them. An encrypted key file resists this. The cookie does
  not, but its reader can neither approve nor send without the password, if
  there is one.
- It can call `neptune-core`'s JSON-RPC, which asks for no credential, and in which
  `neptune-defi` turns on `personal_send`. That spends the coins of account 0 of an
  18-word phrase. The server does not check a request's origin or content type
  either, so a web page that the user visits can send such a request too, though
  it cannot read the answer, unless the browser keeps pages from reaching
  127.0.0.1.

So a dapp that the user does not trust runs as another user of the operating
system, or in a container, with access to its token file, to the plugin cookie and
to the port of `neptune-defi`, but not to that of `neptune-defi-wallet`. With the
plugin cookie it could pass for `neptune-defi` towards other plugins, but it can
neither answer nor call under another dapp's token. The second way is open even then, and to
anything that can reach the port. `neptune-core`'s JSON-RPC stays as it is, so
approval protects the coins of a 24-word phrase, which `neptune-core` cannot spend,
and not those of an 18-word phrase from a program that calls `neptune-core`
directly. Third-party dapps belong with a 24-word phrase, in an account that
holds no more than they need.

### 4.7 Vaults, in `neptune-sofun`

Vaults are more general than SOFuN, but SOFuN is for now their only user, so
`neptune-sofun` holds them. It holds the vault type scripts,
`Vault(NativeCurrency, Bearer)` for vNPT among them, registers them with the
wallet, and computes their witnesses with `Vault::type_script_and_witness`.
Spending vNPT therefore needs `neptune-sofun` running (§4). Should another
dapp come to use vaults, they move to a dapp of their own.

Every vault is announced on chain, with its UTXO and both randomnesses, so that
anyone can spend it. `neptune-sofun` records every vault announcement of its
type scripts, and drops a vault when it is spent. A vault announcement's second
element is its sender randomness, so the UTXO index, which keys announcements
by their first two elements, cannot find all vaults. `neptune-sofun` therefore
catches up as the wallet does (§3.6), reading every block from the first
vault's height.

A deposit outputs a new vault holding NPT and a vNPT token of as much. A
withdrawal burns vNPT and takes as much NPT from a vault. vNPT is redeemable
against any vault, so a withdrawal may spend any vault holding enough.
`neptune-sofun` chooses one at random among them, so that withdrawals made at
the same time rarely spend the same vault, of which only one could be confirmed.
It excludes the vaults that its own unconfirmed transactions spend.

A transaction spends at most one vault and creates at most one, by the vault
type script's rules. So a withdrawal of less than the chosen vault holds
outputs a new vault with the rest, announced like every vault, and a
withdrawal of more than any one vault holds takes several transactions.

The user asks for deposits, withdrawals and vNPT sends with
`neptune-defi-wallet-cli dapp sofun`, which calls the methods `vault_*` of
`neptune-sofun` with `defi_askDapp` (§4.2). `neptune-sofun` also
describes vNPT and vaults to the wallet. The user approves the transactions in
the wallet.

`neptune-sofun` keeps the vaults only in memory. At every start it reads the
chain again, from a height the user can give, and withdraws nothing until it
reached the tip. It also forgets which vaults its unconfirmed transactions
spend, so a withdrawal after a restart may choose such a vault, and then only
one of the two transactions can be confirmed.

The methods `bid_*` place, cancel, claim and list the account's SOFuN orders in the
same way. `neptune-sofun` keeps one thing about them on disk, the index of the next
order (`sofun-design.md`).

## 5. Transactions

### 5.1 Building

The wallet builds a primitive witness with
`PrimitiveWitness::generate_primitive_witness_with`. In a dapp's transaction
a placeholder stands for the witness of each of the dapp's type scripts until
the dapp hands it in (§4). Lock scripts are the standard ones of each key
type. Inputs are chosen among the tracked UTXOs, besides those a dapp names,
such as the vault of a withdrawal (§4.7). The wallet validates the primitive
witness before proving it.

The fee is the `--fee` given to the command or, by default,
`max(0.01 / 0.6, n · 0.0005)` NPT for `n` inputs, the least fee that an
upgrader would raise and a node would relay as a proof collection at
`neptune-core`'s defaults. The first term is rounded up to a whole nau and then
raised past the loss of an `f64` multiplication by 0.6, about 2^-50 of it. Up to
the cap of 10 inputs the first term is the larger one, so the default is about
0.0167 NPT whatever the number of inputs. The fee is paid from the inputs, so it
enters input selection.

The wallet submits single proofs, which need no upgrader, and which at
`neptune-core`'s defaults are relayed whatever their fee and merged for less
than the default. The fee decides two things. A composer takes transactions in
the order of their fee per byte, by default one per block, so the others wait to
be merged. And a composer that adds a transaction to a block it has already
proven asks 0.2 NPT, so one at the default fee waits for a block composed
afresh. No fee makes a node of someone else's update the transaction to a new
tip, except a composer for its own block; the user's own node does it (§5.2).

A transaction takes at most 10 inputs. The wallet proves its transactions
itself (§5.2), and the memory that proving takes grows with the number of
inputs: at 10 inputs under the ML-DSA-44 lock script, `Forge` takes 50 GiB
(§5.2). The wallet selects the largest UTXOs first, up to that cap, among those
unspent and released by the transaction's timestamp; a time-locked UTXO is
spendable only after its release date. If they do not cover the amount and the
fee, it refuses and says how much one transaction can pay; the user then runs
`consolidate`, which pays the smallest UTXOs, up to the cap, to one
viewing-address key of the wallet, as `neptune-core`'s consolidation does.

Change, and a consolidation's output, go to the viewing-address key at the
first index at which no UTXO was found, notified on chain; for an account of
a 24-word phrase, to that key's ML-DSA variant, so that the account's signing
key spends it. A UTXO of an ML-DSA variant is unlocked by a signature of the
signing key at its index on the kernel's MAST hash. The kernel does not
depend on the lock scripts' witnesses, so the wallet builds it with any
signature standing in and then signs it.

Every transaction the wallet builds *retires*: it carries an announcement of a
timestamp `t`, and a block whose timestamp exceeds `t` is invalid if it
contains the transaction. Consensus enforces this from hardfork delta on. The
wallet sets `t` to the first full hour no less than 6 hours after the
transaction's timestamp. A block's timestamp exceeds its parent's, so once a
block's timestamp is at least `t`, no descendant of it can confirm the
transaction. The clock passing `t` is not enough, since a block's timestamp may
lie before the time at which it was found.

Nodes, by policy, admit a transaction only if it retires at least 4 hours and 5
minutes later, merge it only if at least 5 hours and 35 minutes later, and
compose with it only if at least 2 hours and 5 minutes later, since a block
inherits the earliest retirement of the transactions merged into it. So a
lifetime of 6 hours leaves 3 hours and 55 minutes for composing; a lifetime of
1 hour would be refused. Proving takes far less than either margin; what bounds
it is that a node admits a transaction only if it was built on one of the last
4 blocks (§5.2). The
announcement is public and `neptune-core`'s wallet sets none, so it shows that
another wallet built the transaction. The hour is full so that it does not also
show when.

The wallet records every transaction it builds: the payments asked for, the fee,
the timestamp, the inputs' absolute index sets, the announcements, `t`, whether
it was submitted, and its *outcome*, which is none until a block decides it. The
first of these that holds for a block is the outcome:

1. **Confirmed**, if the block spends all the inputs and contains all the
   announcements.
2. **Conflicted**, if the block spends any of the inputs: another transaction
   did, such as one of a second copy of the wallet.
3. **Retired**, if the block's timestamp is at least `t`.

An outcome names its block, and is undone when that block is rolled back. The
announcements tell the transaction from another with the same inputs, since
among them is the encrypted notification of an output, with its random sender
randomness; updating, merging and chaining a transaction keep its announcements
and its absolute index sets. The outputs are not compared: if a recipient spends
a payment before it is confirmed, `Chain` cancels the output, and the block does
not show it.

The inputs of a transaction without an outcome are reserved: the wallet's next
transaction spends others, since of two transactions spending one UTXO only one
is confirmed. The caller releases a transaction it will not submit, which drops
its record; one that was submitted cannot be released. The change of an
unconfirmed transaction has no leaf yet, so it is not spendable until the
transaction is confirmed; when the wallet refuses a send for want of funds, it
says how much its unconfirmed transactions hold.

The records are saved with the state, so the state file shows whom the account
paid. They are not on the chain, so a wallet restored from its phrase does not
have them. After a reorganization deeper than the driver follows, the wallet
scans the chain again and keeps them.

### 5.2 Proving and submitting

The wallet proves its transactions itself, through the chain pipeline (§1.1),
and submits a single proof with `wallet_submitTransaction`; no one has to raise
anything. Defi wallets are assumed to run on machines that can. The wallet
never sends a primitive witness: it reveals the transaction's secrets.

1. **Forge.** The wallet proves each lock script and each type script, one
   after another, and then `Forge`, which verifies them.
2. **Advance.** A node admits a transaction only if it was built on one of the
   last 4 blocks, the tip or one of its 3 parents (`MAX_TX_SYNC_DEPTH`). If
   more than 1 block has arrived since the transaction was built, the wallet
   brings it to the tip with `Advance`, and asks again, until at most 1 block
   has arrived. It reads the new removal records from the node's archival
   mutator set (`wallet_restoreMembershipProof`) and the AOCL leafs appended
   since from the blocks in between, and checks that these leafs take the old
   AOCL to the new one, which fails on a reorganization past the block it built
   on.
3. **Fix.** The wallet turns the proof into a single proof, which leaves 2
   blocks for `Fix` and submission.
4. **Submit.** The wallet records the transaction as submitted and saves its
   state before it sends the transaction, and does not send it if saving fails,
   so it never loses track of a transaction that a node may have. If the node
   refuses the transaction, or is shutting down, no one has it, and the wallet
   drops its record. If the call fails otherwise, the node may have it, and the
   record stays until a block decides it; a refusal of a later attempt then
   proves nothing, and the record stays too. A transaction not submitted when
   the wallet stops is dropped, since its proof is not saved.

The wallet stops if proving takes so long that the transaction retires within
4 hours and 5 minutes, since no node would then admit it.

Measured on 2026-12-17, by the ignored test `chain_pipeline_cost` in
`wallet/signing.rs`, on an NPT transaction whose inputs are all under the
ML-DSA-44 lock script, with 2 outputs:

| | 1 input | 10 inputs |
|---|---|---|
| Lock scripts, one after another | 78 s | 10 proofs of 77 to 105 s, 924 s in all |
| `NativeCurrency` | under 1 s | under 1 s |
| `Forge` | 77 s, 12.4 GiB | 439 s, 49.9 GiB |
| Forge in all | 159 s | 1,365 s |
| `Fix` | 36 s, 6.3 GiB | 39 s, 6.5 GiB |
| In all | 3 minutes 18 s | 23 minutes 26 s |

A lock script's proof peaks at 12.4 GiB. The machine is an Intel Core i9-12900K
with 123 GiB of memory, the build is a release build with Triton VM 9.1.0, the
proofs were made by `neptune-prover`, one process per proof, and the run had
`RAYON_NUM_THREADS=10` and `TVM_LDE_TRACE=no_cache`. `Advance` was not
measured. At the target block interval of 588 seconds, 23 minutes is 2.4 blocks
on average, so a transaction of 10 such inputs is usually advanced once.

Measured on 2026-12-18 in the same way, by the ignored test
`vault_pipeline_cost` in `vault.rs`:

| | Deposit | Withdrawal that leaves a rest |
|---|---|---|
| Inputs | NPT | NPT, vNPT, the vault |
| Outputs | NPT, vNPT, the vault | NPT twice, vNPT, the vault |
| Forge in all | 219 s | 435 s |
| `Fix` | 61 s | 42 s |
| In all | 4 minutes 40 s | 7 minutes 59 s |
| Peak memory | 12.6 GiB | 24.8 GiB |

The NPT and vNPT inputs are under the ML-DSA-44 lock script.

Measured on 2026-12-25 in the same way, by the ignored test
`cancelling_or_claiming_cost` in `standing_swap_order/sofun/fill.rs`:

| | Cancelling a bid | Claiming a reward |
|---|---|---|
| Inputs | the bid, NPT | the reward |
| Outputs | vNPT | NPT |
| Forge in all | 258 s | 93 s |
| `Fix` | 36 s | 36 s |
| In all | 4 minutes 53 s | 2 minutes 8 s |
| Peak memory | 24.7 GiB | 12.6 GiB |

The NPT input is under the ML-DSA-44 lock script, and pays the fee.

Once the node has the transaction, it is the node's. It admits it at
`UpgradePriority::Critical`, as it does every transaction submitted over RPC,
relays it, and updates its single proof to every new tip, which our own node
does whether or not it runs with `--tx-proof-upgrading`.

The wallet submits a transaction once and never builds it again by itself. A
transaction that left the mempool, because it was evicted or never reached it,
may still be held by another node, so it counts as unconfirmed until a block
decides it (§5.1). When it retires, the wallet reports that it was not
confirmed, with the number of blocks since: only a reorganization past the
block at which it retired could still confirm it. The user then decides whether
to send again.

A transaction retires before the mempool's age limit of 10 hours.

### 5.3 What it can do

- Send NPT to any address.
- Send the coins of a registered type script, such as vNPT, to any address.
- Build, prove and submit a dapp's transaction, such as a deposit into a
  vault or a withdrawal from one (§4.7).
- Consolidate small UTXOs into one (§5.1).

## 6. Interface

A *user's client* is a program with which the user operates
`neptune-defi-wallet`. It connects over TCP to port 9803 of 127.0.0.1, unless
`neptune-defi-wallet` is told to use another. No dapp uses this port.

```
browser page
     |  HTTP
web server      neptune-defi-wallet-cli
     |                 |
     +--------+--------+
              |  127.0.0.1:9803
neptune-defi-wallet ------ neptune-defi ------ neptune-sofun
                    plugin              plugin  \--- other dapps
```

**The connection.** The two exchange JSON objects, one per line, and begin with a
handshake. It is the one between `neptune-defi` and a plugin, but its key is the
cookie of `neptune-defi-wallet`, 32 random bytes in a file that only the user can
read, which `neptune-defi-wallet` writes anew at every start.

```
client                                 neptune-defi-wallet
   |-- hello: protocol, nonce C ----------->|
   |<- challenge: protocol, nonce W, proof -|
   |   checks the proof, else disconnects   |
   |-- proof ------------------------------>|
   |        checks the proof, else refuses  |
   |<- welcome -----------------------------|
   |-- JSON-RPC request ------------------->|
   |<- JSON-RPC response -------------------|
```
```
{"hello":{"protocol":1,"nonce":"…"}}
{"challenge":{"protocol":1,"nonce":"…","proof":"…"}}
{"proof":"…"}
{"welcome":{}}
{"jsonrpc":"2.0","id":1,"method":"defi_balance","params":[0]}
{"jsonrpc":"2.0","id":1,"result":{…}}
```

A proof is HMAC-SHA256 under the cookie, of these lines: the name of its author,
which is `neptune-defi-wallet` or `neptune-defi-wallet-client`; C; W; and the
address and port of `neptune-defi-wallet`, which each side takes from its own end
of the connection. So the cookie is never sent, a program without it is refused,
and a client does not mistake another program that listens on the port, or that
forwards the handshake from another port, for `neptune-defi-wallet`. The handshake
takes at most 5 seconds, and a message has at most 64 MiB.

The requests of one connection are answered one after another. A client that
wants several answered at once opens several connections.

**The web server.** A browser cannot open a TCP connection of this kind. So a
wallet in the browser takes a web server, which is one more user's client:
`neptune-defi-wallet` cannot tell which kind of client it serves. It is not
written yet. It must do the following.

- It runs on the user's machine as the user, serves the page on 127.0.0.1, and
  passes the page's requests on to `neptune-defi-wallet`.
- It authenticates the browser, since any website or program could otherwise send
  it requests. At its start it opens a link such as
  `http://127.0.0.1:9805/#<key>`. A browser does not send what follows the `#`, so
  the page has the key without its crossing a connection, and proves with HMAC
  that it knows it.
- It refuses requests with another `Host` or `Origin` than its own.

This does not protect the user from a false page. If the web server is not
running, another program can listen on its port and serve a page that looks the
same. So the user opens the page by the web server's link, not by a bookmark.

**The password.** What spends, or lets a dapp spend, takes the password if the
key file has one. The client sends a proof in its place. The web server passes the
proof on unchanged, so it does not learn the password.

```
browser page            web server            neptune-defi-wallet
     |-- defi_passwordNonce ->|-- the same --------->|
     |<-----------------------|<- nonce N, salt, rounds
     |   the user types the   |                      |
     |   password             |                      |
     |-- defi_withPassword -->|-- the same --------->|
     |<-----------------------|<- result ------------|
```
```
{"method":"defi_passwordNonce","params":[]}
{"result":{"nonce":"…","salt":"…","rounds":210000}}
{"method":"defi_withPassword","params":{"nonce":"…","method":"defi_approve",
  "params":"[\"<id>\",\"<MAST hash>\"]","proof":"…"}}
```

- K, 32 bytes, is PBKDF2-HMAC-SHA512 of the password, with the salt and the rounds
  of the key file (§3.5). It is the key that encrypts the key file.
- A is HMAC-SHA256 under K of the text `approval`.
- The proof is HMAC-SHA256 under A of three parts, joined by newlines: N in
  lowercase hex, the method, and the parameters.

The parameters are JSON inside a string, so that both sides compute the proof of
the same text. The proof authorizes that method with those parameters, and
nothing else. `neptune-defi-wallet` accepts N once, whether or not the proof is
right, so a proof works once. The cryptography interface of browsers has all of
these functions.

`neptune-defi-wallet` computes A at its start, when the user types the password,
and keeps it in memory. It keeps neither the password nor K.

The messages after the handshake are not encrypted. Whoever is allowed to capture
packets on this machine can read them, and can try passwords against a proof, each
at the cost of 210,000 rounds. A weak password could be found that way. A client
refuses a smaller number of rounds, which would make that cheaper.

An amount is a string that counts nau, as in `neptune-core`'s interface. Where a
method takes an account, 0 is the default. The user's client calls these. Those
marked P are called through `defi_withPassword` if there is a password:

| Method | Takes | Returns |
|---|---|---|
| `defi_status` | | whether the wallet is ready; the network, the block applied last, the node's height and when its tip was made, the node's peers, and whether the wallet has caught up |
| `defi_dial` | a multiaddress | |
| `defi_accounts` | | the accounts, each with its label and its available NPT |
| `defi_createAccount` | a label | the account's number |
| `defi_labelAccount` | an account and a label | |
| `defi_balance` | an account | the NPT that is available, that is time-locked, that unconfirmed transactions hold, and that shares a UTXO with other coins; and the other coins by type script (§3.4) |
| `defi_receivingAddress` | an account | an address to receive a payment |
| `defi_send` | an account; payments, each an address and an amount; optionally a fee; optionally `preview` (P without it); optionally `allowLustration`, true if left out | the transaction's id, its fee and when it retires; with `preview`, what the transaction would do |
| `defi_consolidate` | an account; optionally a fee; optionally `preview` (P without it); optionally `allowLustration` | as `defi_send` |
| `defi_cancel` | an id | |
| `defi_history` | an account; optionally a page, of 100 entries of each list | the UTXOs received, and the transactions, each with its state |
| `defi_rescan` | | |
| `defi_connect` | a dapp's name and an account | the path of the token file |
| `defi_disconnect` | a dapp's name and an account | |
| `defi_alwaysAllow` | a dapp's name, an account, and whether to allow (P, if so) | |
| `defi_askDapp` | a dapp's name, an account, a method of the dapp's and its parameters (P, if the dapp is always allowed and the method does not only read) | the result of the method |
| `defi_connections` | | the connections, each with its type scripts, its methods and whether it is always allowed |
| `defi_pending` | | the transactions that wait for approval, each as §4.4 describes, with its MAST hash |
| `defi_approve` | an id and a MAST hash (P) | as `defi_send` |
| `defi_screens` | an account | the screens of §6.1: the wallet's, then one for each dapp connected to the account |
| `defi_passwordNonce` | | a nonce, the salt and the rounds |
| `defi_withPassword` | a nonce, a method, its parameters and a proof | the result of the method |

With `preview`, `defi_send` and `defi_consolidate` build the transaction,
return what it does, in the form that an approval shows a dapp's transaction
in, and then forget it, so that its inputs are free again. It is sent only by a
second call without `preview`, which picks the inputs again. Both clients show
the preview first, and send only when the user confirms: `ui` on Enter, and the
line client on `y`, or at once with `--yes`. A preview spends nothing, so it
takes no password.

Consensus has a transaction lustrate an input whose AOCL leaf index is at most a
bound that the block's proof of work gives: an announcement makes the input
public, its amount included. The wallet adds those announcements itself. What it
returns for a transaction, preview or approval, lists the amounts it lustrates,
and the clients say "lustrates: none" when there are none. With `allowLustration`
false, the wallet spends only UTXOs that need no lustration at the node's tip, and
if they do not pay for the transaction it says so. `ui` draws the parameter as a
box to tick, ticked at first; the line client has `--no-lustration`.

A dapp calls these in its session (§4.2), for its connection's account:

| Method | Takes | Returns |
|---|---|---|
| `dapp_register` | its name, its type scripts, and the descriptions of its own methods | the account and the network |
| `dapp_receivingAddress` | | the account's receiving address, as `defi_receivingAddress` gives it |
| `dapp_utxos` | | the account's UTXOs that the dapp can spend now, each with an id and its coins |
| `dapp_transact` | the ids of inputs; inputs that are not the account's, with what unlocks them; outputs; announcements; optionally a fee and a note | an id, the kernel, and the salted inputs and outputs |
| `dapp_prove` | the id, and the witnesses of its type scripts | |
| `dapp_transaction` | the id of one of its transactions | its state |
| `dapp_cancel` | the id of one of its transactions | |
| `dapp_key` | an index | the dapp key (§4.5) |
| `dapp_hashLock` | a hash function's code and an index | the image of the hash-lock secret |
| `dapp_hashLockSecret` | a hash function's code and an index | the hash-lock secret |

An output goes to an address, goes back to the account, or is a UTXO that the
dapp gives in full. `neptune-defi-wallet` calls three methods on a dapp by itself.
`dapp_describe` takes a list of coins, grouped by type script, and returns a text for
each group. `dapp_constrained` takes nothing and returns what the dapp holds for
the account under a condition, each an amount and a text naming its coin, such as the vNPT
that an open bid offers; the balance lists them. `dapp_connected` tells the dapp
that the user connected it, so that it registers.

The user rejects a dapp's transaction with `defi_cancel`. The command-line
client shows a waiting transaction in full and asks for the password to approve
it.

`defi_send` and `defi_consolidate` build the transaction, which reserves its
inputs, and return before it is proven, since proving takes minutes. They are
refused while the wallet has not caught up, since a UTXO it takes for unspent
may be spent. The wallet proves one transaction at a time, because one proof can
take 50 GiB, and the others wait in a queue. A transaction's id is the hash of
its inputs' absolute index sets and its announcements, which updating, merging
and chaining keep (§5.1). Its state is drafted, while it waits for its
dapp's witnesses, waiting for approval, queued, proving, submitted,
confirmed, conflicted, retired, or failed with a reason. `defi_cancel` drops one
that was not submitted, and is refused after that. A restart drops those not
submitted, and forgets those that failed.

`defi_receivingAddress` gives the receiving address at the first index at which no
UTXO was found, the key type for payments from others. It gives the same address
until a payment to it is confirmed, so two payers asked before then can be linked.

`defi_rescan` forgets the blocks applied and scans the chain again from the
birthday, as the wallet does by itself after a reorganization deeper than the
driver follows. It keeps the transactions.

Importing UTXOs notified off-chain (§3.1) is left for later. Until then the
balance for an 18-word phrase may be lower than `neptune-core`'s.

Depositing into a vault and withdrawing from one are `neptune-sofun`'s
operations (§4.7), not the wallet's. A graphical wallet reaches a dapp's
operations with `defi_askDapp`. The daemon itself takes `--guesser-fraction`, the
fraction of a composed block's reward that the user's composer gave the guesser,
for recovering composer rewards (§3.1).

The interface hands out no phrase, password or key file, as `neptune-core`'s
hands out no seed. A wallet with a 24-word phrase is created either by pairing
with a hardware wallet, which hands it the viewing node and signs for it, or by
typing the phrase and its password into the terminal, at
`neptune-defi-wallet --import-phrase`, after which the password is typed at
every start (§2.2). The daemon holds the accounts of the phrase that was typed in,
if there is one, and otherwise those of `neptune-core`'s phrase.

### 6.1 Screens

A *screen* is a list of methods that a user's client shows together. It is
data, which `neptune-defi-wallet` hands out: a name, a line of help, optionally a
*view*, and a list of *actions*. The view is a method that only reads. The client
calls it when the screen opens, and shows its result. An action is a method that
the user starts after typing its parameters. One description of the screens is
drawn by two clients: one in the terminal, and one as a web page.

Each method is described as a dapp describes its own (`Method`, of
`dapp_register`), with these additions:

- A result may be a `record`, one object with fields, beside `rows` and
  `transaction`.
- A field may be of type `rows`, with fields of its own: a list of objects inside
  a parameter or a result. Its fields are not of type `rows`.
- A field may be `optional`. The client leaves it out if the user types nothing.
- A field may be of type `date`, `hash` or `boolean`.
- A field's name may be a path, names joined by dots, which reaches into an
  object: `status.state` is the field `state` of the field `status`.

A client fills in the parameters by these rules, the same for every method:

- A parameter named `account` is not typed. It is the account that the user
  selected.
- A parameter that has the name of a field of the row that the user selected in
  the view takes that field's value, which the user may change. So `bid_cancel`
  takes `bid` from the selected row of `bid_list`.
- The view is called with no typed parameter: with `account`, and without the
  optional ones.

A client calls a dapp's method through `defi_askDapp`, and the wallet's own
directly. If the call is refused because it takes the password, the client asks
for it and calls again through `defi_withPassword`. So no description says which
method takes the password: `neptune-defi-wallet` decides, as before.

Approving is the one thing not drawn from a screen. What the user approves is
what the account pays, so each client shows a waiting transaction in its own
fixed words, as the command-line client does, and then calls `defi_approve`. It
does so after an action whose result is `transaction`, and when the user selects a
row of the screen whose view is `defi_pending`.

`defi_screens` takes an account and returns its screens: those of the wallet, then
one for each dapp connected to the account. A dapp's screen follows from what the
dapp registered. Its name is the dapp's, its view is the first of its methods that
only reads and takes no parameter, if there is one, and its actions are the
others. Dapps register nothing new.

| Screen | View | Actions |
|---|---|---|
| Overview | `defi_status` | `defi_dial`, `defi_rescan` |
| Accounts | `defi_accounts` | `defi_createAccount`, `defi_labelAccount` |
| Balance | `defi_balance` | `defi_receivingAddress`, `defi_consolidate` |
| Send | | `defi_send` |
| History | `defi_history` | `defi_cancel` |
| Approvals | `defi_pending` | `defi_cancel` |
| Dapps | `defi_connections` | `defi_connect`, `defi_disconnect`, `defi_alwaysAllow` |

```
{"method":"defi_screens","params":{"account":0}}
{"result":[
  {"name":"Balance","help":"…",
   "view":{"name":"defi_balance","help":"…","onlyReads":true,
           "params":[{"name":"account","type":"integer"}],
           "result":{"record":[{"name":"available","type":"amount"},…,
             {"name":"otherCoins","type":{"rows":[{"name":"description",
               "type":"text","optional":true},…]}}]}},
   "actions":[…]},
  …,
  {"name":"neptune-sofun","dapp":"neptune-sofun",
   "view":{"name":"bid_list",…},
   "actions":[{"name":"bid_cancel",…,"params":[{"name":"bid","type":"integer"}],
               "result":"transaction"},…]}]}
```

**The terminal client** is `neptune-defi-wallet-cli ui`, drawn with `ratatui`,
which the workspace has already, in the layout of `neptune-dashboard`: a title
line, the screens listed in a box on the left, and the open screen on the right,
its view's result as lines of a name and a value, then its actions. It draws only
ASCII characters and the 16 basic colours, which GNU screen and tmux show. It
opens on the Overview. The box lists the dapps' screens indented under Dapps, at
most ten: those opened most recently, in the order of the screens, so that opening
one moves none. Enter on a connection on the Dapps screen opens its dapp's screen,
listed or not.

The wallet is *ready* if it has caught up, the node has a peer, and the node's
tip was made less than two hours ago, about 15 times the time between blocks.
Then what it shows is likely what the network agrees on; the Overview says so
before the user sends or receives. The node's peers come from `network_peers` of
`neptune-core`, which `neptune-defi` reaches by turning on the `network` namespace,
as it does for `defi_dial`. Each peer is listed with the height of the tip it
last claimed, which is not checked.

A value too long for its line, such as an address of 3,482 characters, is shown
with its middle replaced by `...`. Highlighting and copying take the whole value.
A double-click on a value highlights it, and so do the arrow keys, so that the
mouse is never needed, and Ctrl+C copies the highlighted value; with none
highlighted it does nothing. Since the client takes the mouse for this, the
terminal's own selection takes Shift. Copying sets the desktop's clipboard, which
does not work over SSH, and sends OSC 52, which asks the terminal to set its
clipboard, wrapped for GNU screen. GNOME Terminal ignores OSC 52, and tmux takes
`set-clipboard on`. A paste goes into the field that has the focus, where every
printable key is text.

No key is Ctrl-A or Ctrl-B, which GNU screen and tmux take, nor a function key or
an Alt combination, which they may garble. Esc, which they delay, has Ctrl-G
beside it. The line commands stay as they are.

Checked by hand on 2026-12-26, in GNU screen on a desktop with Wayland: the
client draws whole, the keys work, a double-click sent as the terminal sends it
highlights a value, Ctrl+C puts all 3,482 characters of an address on the
desktop's clipboard, and the address typed into the Send form as key presses, as
screen passes on a paste without bracketed paste, is read and sent. Not checked
yet: tmux, a desktop terminal's own mouse, and OSC 52 over SSH.

**The web client** is a page that the web server of §6 serves: one HTML file and
one script, compiled into the web server, with no build step and no framework.
The web server is `neptune-defi-wallet-web`, written with `axum`, which the
workspace has already. It draws nothing itself: it relays.

At its start the web server takes a key B of 32 random bytes and opens the link
`http://127.0.0.1:9805/#<B in hex>`. The port is fixed. A port chosen at random
would not keep another program from it, since there are only 65,536 ports to
try. The page reads B after the `#` and removes it from the address bar. The
web server answers these requests, and refuses every request whose `Host` is not
`127.0.0.1:9805`:

- `GET /` and `GET /page.js`: the page. Neither holds a secret. Both carry the
  header `Content-Security-Policy: default-src 'self'`, so no other script runs,
  and the page puts a dapp's text into the document as text, never as HTML.
- `GET /nonce`: a nonce M of 16 random bytes, which works once and for 60 seconds.
- `POST /rpc`: one JSON-RPC request, with the headers `X-Nonce`, which is M, and
  `X-Proof`, which is HMAC-SHA256 under B of M in lowercase hex, a newline, and
  the body. The web server refuses the request unless its `Origin` is
  `http://127.0.0.1:9805`, M is one it gave and has not taken back, and the proof
  is right. It takes M back whether or not the proof is right. Then it opens a
  connection to `neptune-defi-wallet`, as any user's client does, sends the
  request on one line, and returns the response.

A proof under B goes with every request, rather than a cookie, so the browser
attaches no credential by itself to a request that another page makes.

```
browser page               web server                 neptune-defi-wallet
   |-- GET / --------------->|                              |
   |<- page -----------------|                              |
   |   reads B after the #   |                              |
   |-- GET /nonce ---------->|                              |
   |<- M --------------------|                              |
   |-- POST /rpc: M, proof,  |                              |
   |   defi_screens -------->|-- handshake, defi_screens -->|
   |<- screens --------------|<- screens -------------------|
   |   draws the screens     |                              |
   |-- (M', proof) defi_send>|-- defi_send ---------------->|
   |<- refused: password ----|<- refused: password ---------|
   |-- (M'') defi_passwordNonce, then (M''') defi_withPassword,
   |   relayed as above      |                              |
```

## 7. Plugins asking each other, and SOFuN

A fill pays the composer two things, and they go to two places.

- The composer's share of NPT goes to `neptune-core`'s wallet, through
  `personal_generateAddress`, as it does today.
- The order's vNPT is a coin of a smart contract, which `neptune-core`'s
  wallet refuses, so it goes to an address this wallet hands out.

`neptune-sofun` asks `neptune-defi-wallet` for that address, and `neptune-defi`
carries the request.

**Requests between plugins.** A request names the plugin it is for, by the name
that plugin gave in its handshake. `neptune-defi` passes it on, with the asker's
name, and passes the response back. `src/plugin.rs` documents the messages.

- No two plugins connected at once have the same name. A second one is refused.
- `neptune-defi` gives a request an id of its own towards the answerer, so two
  askers may use the same id. It takes a response only from the plugin that was
  asked, and only once.
- The asker gets an error if no plugin of that name is connected, if it
  disconnects, if 64 requests already wait for its answer, or after 60 seconds.
- A plugin answers requests while its own are unanswered, so two plugins can ask
  each other at once.
- A message has at most 64 MiB. A longer one, or one that is not of the protocol,
  ends the connection of the plugin that sent it.

Every plugin proves to `neptune-defi` that it knows the cookie, which only the
user can read. But a plugin chooses its name, so the name does not prove which
program asks or answers. Between a dapp and `neptune-defi-wallet`, the token does
(§4.2).

The answer to `dapp_receivingAddress` is a receiving address, which for a 24-word
phrase is a lock-script-hash address (§2.3). The user says which account it is of,
with `neptune-sofun --composer-account`. `neptune-defi-wallet` answers with the
same address until a UTXO under it is confirmed, and with the next unused one
after that. `neptune-sofun` asks before every fill, so a fill pays an address no
confirmed fill has paid, and fills that are never mined cost no key. If there is
no answer, `neptune-sofun` fills no vNPT order for that block, and the node
composes with its own coinbase transaction.

## 8. Implementation plan

Each phase ends with its tests passing and is committed separately.

1. **Move recovery into `neptune-wallet`.** Move the scanning and recovery
   functions of §3.1 from `neptune-core`'s `wallet_state.rs` to
   `neptune-wallet`, behaviour unchanged, taking keys rather than a
   `WalletEntropy` wherever they need only keys. `neptune-core`'s wallet tests
   are the check.
2. **Keys.** `neptune-defi/src/wallet/keys.rs`: the seed manager, the BIP-39
   seed through `tiny-bip39`, BIP-32 hardened derivation with `hmac`, `sha2` and
   `k256` for the addition modulo `n`, the signing key's seed `ξ`, the viewing
   entropy and the hash-lock secrets, reading the phrase from `wallet.dat`, and
   the key file, with `aes-gcm` and `pbkdf2`. `hmac` and `pbkdf2` are in the
   tree only through other crates, so they become direct dependencies of
   `neptune-defi`, at pinned versions. Tests:
   - BIP-32's published test vectors for hardened children;
   - for an 18-word phrase, every key of a type `neptune-core` knows equals
     `WalletEntropy`'s, key for key;
   - the formulas of §2, given the encoding of a `SecretKeyMaterial` in place
     of a `Digest`'s, return `WalletEntropy`'s keys of every type, which shows
     the formulas are the same;
   - distinct accounts give distinct viewing entropies, signing seeds and
     hash-lock secrets, and so do distinct passwords of a 24-word phrase, and
     distinct indices give distinct signing seeds and hash-lock secrets;
   - `enc` is injective, also where zero padding makes two purposes' bytes
     agree, and distinct purposes give distinct hash-lock secrets;
   - a key type of `neptune-defi`'s own gives key seeds distinct from those of
     every type `neptune-core` knows, for either phrase length;
   - a password with non-ASCII characters gives BIP-39's seed for its NFKD
     form, and a phrase typed with capitals or extra spaces gives the seed of
     the same phrase written plainly;
   - a typed 18-word phrase is refused with a message naming
     `import-seed-phrase`, and so is every length but 24 typed in;
   - the key file, holding either node, without a password gives the same
     viewing entropy and signing seeds as the phrase; with one, it gives them
     with the password and is refused with any other; a file whose version
     or flag was altered is refused, and so is an encrypted one whose content
     byte or salt was altered;
   - account `a` derived from the stored node `m/44'/C'` equals account `a`
     derived from the phrase, for `a` = 0 and 1.
3. **Signing keys.** ML-DSA-44 `KeyGen` from `ξ` and signing, by FIPS 204,
   and the ML-DSA-44 lock script from the existing implementation in Triton
   assembly; the ML-DSA variants of receiving-address and viewing-address
   keys (§2.2). Tests: `KeyGen` and signing match FIPS 204's published test
   vectors; a transaction spending a UTXO under an ML-DSA variant validates as
   a primitive witness, and fails with a signature on another kernel or under
   another key; a variant differs from the plain key only in the lock script;
   a variant's lock-script-hash address pays the key under that lock script;
   the lock script's cost, measured.
4. **Scanner.** First, `ObservedBlock` gains the height, `was_guessed_by`
   and the guesser's outputs with their leaf indices; test: on a RegTest
   block, they equal the block's own. Then, given a block update and the seed
   manager's keys, the UTXOs found and the UTXOs spent. Test: on the same
   blocks and 18-word phrase, the scanner finds exactly what `neptune-core`'s
   wallet finds, on a RegTest chain with on-chain, guesser-fee and
   composer-reward UTXOs.
5. **State and catching up.** Persistence, keyed by account, the birthday, and
   rollback with the driver; `Driver::resume`, `Driver::catch_up` and
   `Chain::blocks` (§3.6). Tests: a reorganization restores the earlier state;
   a restart resumes where it stopped; catching up from a birthday on RegTest
   finds exactly the UTXOs and spends that following the chain block by block
   finds; a reorganization during the catch-up is followed.
6. **Building.** NPT sends and consolidation. Tests: both validate as a
   primitive witness; change goes to a viewing-address key; selection takes the
   largest UTXOs up to the input cap and refuses an amount beyond them;
   a second transaction spends none of the first's reserved inputs, and
   does once the first is released or a block decides it; a
   transaction retires at a full hour, 6 to 7 hours after its timestamp;
   `consolidate` merges the smallest UTXOs into one; the default fee passes both
   thresholds at 1 input and at the cap, and `--fee` overrides it.
7. **Proving and submitting.** `Forge`, `Advance` and `Fix`, and
   `wallet_submitTransaction`. Tests, on RegTest: a send is confirmed; so is one
   during whose proving 3 blocks arrived, after it is advanced to the tip; one
   that is 4 blocks behind at submission is refused, and its record dropped.
   Every transaction is reported confirmed, conflicted or retired (§5.1). Tests:
   each outcome, also after a reorganization from each to each; a payment that
   its recipient spent before it was confirmed; two copies of a wallet spending
   the same inputs; a submission without an answer, then a restart, then a
   refusal, of a transaction confirmed meanwhile; a state that cannot be saved.
8. **Daemon and client.** The `neptune-defi-wallet` binary on the driver, its
   interface and cookie, and `neptune-defi-wallet-cli`. Tests: every
   method end to end on RegTest through the command line; a client without
   the cookie is refused, and so is one with a parameter the method does not
   know; a transaction can be cancelled until it is submitted; one that cannot
   be saved is reported and not sent; a wallet that has not caught up sends
   nothing; after a reorganization too deep to follow, the wallet scans the
   chain again; the files of a phrase with a password open only with it; a
   second daemon on the same directory is refused.
9. **Plugging in.** The methods of §4, without a dapp's key type,
   which comes with step 14. Steps 10 and 11 change the methods' names and who
   may call them. Tests, with a test dapp on RegTest that uses
   vNPT: a deposit, a send and a withdrawal from a vault are confirmed; the
   dapp works without answering calls, and the wallet shows its descriptions once it
   answers; coins and type scripts that are not the dapp's, malformed NPT,
   a spent or unknown input, and a transaction that the type script rejects are
   refused and reserve nothing.
10. **Accounts.** Those of §2.6, one driver over all accounts, the state
   file's version 2, and the account parameter of the methods and the client.
   Tests: an 18-word phrase has account 0 only, and creating another is refused;
   the accounts of a 24-word phrase have distinct keys; one pass over the chain after a
   restore finds the same accounts, UTXOs and indices as following it did; an
   account is created only after the one before it has a history; a send spends
   one account's UTXOs and returns its change there; a
   reorganization rolls all accounts back; a state file of version 1 is read as
   account 0.
11. **Connections and approval.** The two namespaces, tokens, `defi_connect` and
   what follows from it, the summary of §4.4, approval and the time limit. Tests:
   each credential is refused in the other's namespace; a disconnected token is
   refused and its waiting transactions are dropped; a dapp sees and spends
   nothing of another account or another dapp; nothing is proven before
   approval; an approval without the password or with a wrong one is refused,
   and so are a send, a consolidation and turning on always allowing; a connection that is always allowed
   needs no approval, the same dapp in another account does, and so does
   the first one once the setting is off again; the dapp's token cannot
   change the setting; an approval with another MAST hash is refused, such as after the
   dapp drafted another transaction under the same id; the summary of a
   deposit, a send, a withdrawal, and an output that only looks like change is
   right; a transaction not approved in time is dropped and its inputs are
   available again; connections outlive a restart.
12. **Vaults in `neptune-sofun`** (§4.7). Vault tracking, catching up with
   `Driver::catch_up`, the random choice of vault, deposits,
   withdrawals and vNPT sends. Tests: every kind validates as a primitive
   witness; a partial withdrawal outputs a vault with the rest; a withdrawal
   never chooses a vault that an unconfirmed transaction of its own spends;
   catching up finds exactly the vaults that following the chain finds; on
   RegTest with `--tx-proof-upgrading`, a deposit and a withdrawal are
   confirmed. *Missing:* the RegTest run uses mock proofs. That both kinds can be
   proven is shown apart from a node, by `vault_pipeline_cost`.
13. **Requests between plugins** (§7). Tests: a request reaches the plugin it
    names and no other, and the response returns; two askers may use the same id;
    a request to an absent plugin is refused; a plugin that disconnects
    mid-request, or does not answer in time, yields an error, not a hang; a
    response from a plugin that was not asked is ignored; a name in use is
    refused; two plugins ask each other at once.
    *Sessions* (§4.2). Tests: a dapp with its token gets an address of its account;
    a message with a wrong token, a repeated one and a changed one are refused; an
    answer that `neptune-defi-wallet` did not write is an error; a token opens no
    session of another connection, and nothing on the port of the user's clients;
    a dapp cannot call the user's methods; a disconnected dapp's session ends.
    *The user's clients* (§6). Tests: a client without the cookie is refused, and
    so is an HTTP request; a handshake forwarded from another port fails, and the
    client sends no proof; a proof of an earlier connection, or one that
    `neptune-defi-wallet` sent, is refused; neither the cookie nor the password is
    sent; a proof of the password that another program passes on is accepted,
    works once, and fits one method with its parameters; a deposit asked for by a
    client waits for approval, and is confirmed after it; without the token nobody
    can call a dapp, and no message of a dapp's session passes in one of
    `neptune-defi-wallet`'s, or the reverse; all proofs equal fixed
    vectors, those of the password computed with a browser's functions.
14. **SOFuN.** `neptune-sofun` asks the wallet for its address, and the SOFuN
    proposer plugs into the wallet (§4), which takes the proposer side of
    `sofun-design.md` (its progress phase 3), and the secrets of §4.5. Tests: the
    secrets of distinct dapps, accounts, hash functions and indices are
    distinct, and equal fixed vectors; a dapp gets those of its own connection
    only.
15. **Coin type.** Freeze `C` at the coin type the SLIP-44 registry assigns,
    1031 (§2.4). Test: a phrase's secrets equal fixed vectors.
16. **Screens** (§6.1). The additions to `Method`, and `defi_screens`. Tests:
    `defi_screens` gives the wallet's screens, then one for each connected
    dapp, and the view of `neptune-sofun`'s is `bid_list`; a dapp without a
    method that only reads and takes no parameter has a screen without a view;
    `neptune-defi-wallet` answers every method on a screen; a value of each
    result type is shown by its description without an error, and parameters
    read by each description are taken by the method; a field of the selected
    row fills the parameter of its name, and `account` is never typed; an
    optional field typed as nothing is left out; a registration with rows
    inside rows is refused.
17. **The terminal client** (§6.1). Tests, on `ratatui`'s test backend: fixed
    screens and results draw a fixed buffer; a dapp's text draws without its
    control and reordering characters; the values typed in a form give the
    parameters that `Method::read` gives; a call refused for the password is
    made again through `defi_withPassword`; an action whose result is
    `transaction` shows the waiting transaction in the client's fixed words
    before it calls `defi_approve`.
18. **The web client** (§6.1). Tests: a request with another `Host`, and a
    `POST` with another `Origin` or none, are refused; a request without a
    proof, with a wrong one, with the proof of another body, with a nonce used
    already or older than 60 seconds, is refused, and its nonce is taken back
    all the same; a request with a right proof reaches `neptune-defi-wallet`
    on one line and its response returns unchanged; a proof of the password
    passes through unchanged and is accepted; B is in no response; the page
    carries the security policy and has no inline script. The script's proofs
    equal fixed vectors, checked by `node neptune-defi/web/proof.test.mjs`,
    since `cargo test` runs no JavaScript. How the page draws is checked by
    hand.

## 9. Open questions

- How the wallet imports UTXOs notified off-chain: whether importing
  `incoming_randomness.dat` is enough, or whether the wallet
  should read `neptune-core`'s wallet database for UTXOs notified off-chain.
- What `Advance` costs (§5.2).
- The interface between the wallet and a hardware wallet: how the hardware
  wallet hands over the viewing node, public keys and hash-lock images, signs a
  kernel MAST hash and reveals a hash-lock secret, over which transport, and
  what it shows the user, since it cannot check the hash (§2.2).
- Whether hardware wallets take the depth of a hash-lock secret's path, 9 for
  SOFuN and more for a longer purpose, and which hash functions they compute
  on request (§2.2).
