# Agent tests

Tests of `neptune-defi-wallet` on a RegTest network of several participants on
this machine, each with its own `neptune-defi`, `neptune-defi-wallet` and, for
miners and bidders, `neptune-sofun`. Build the release binaries first:

    cargo build --release -p neptune-core-cli -p neptune-cash -p neptune-defi --bins

## Scripted

    python3 neptune-defi/agent-tests/scripted.py --participants 10 --ticks 150

The participants join and leave, pay each other for made-up expenses with
`neptune-defi-wallet-cli`, place SOFuN bids, and mine with `neptune-cli
mine-blocks-to-wallet`; each miner takes bids at a price chosen at random. The
run directory, `target/agent-tests/scripted` by default, gets `summary.md`
(checks and failed commands), `for-review.md` (every command and its output,
for an LLM to read), `events.jsonl`, `snapshots.jsonl` and the processes' logs.

## Driven by agents

    python3 neptune-defi/agent-tests/scripted.py --participants 6 --serve \
        --run-dir target/agent-tests/agents

starts the network, gives each participant a GNU screen session `ui-<name>`
that runs `neptune-defi-wallet-cli ui`, and mines a block every 20 seconds
until the file `stop` appears in the run directory. An agent then plays a
participant with `persona.md`, filled in with an errand list from
`errands.json`, and sees and presses keys only through `ui.py`.

## What the network needs

Every node is on 127.0.0.1, so the script raises neptune-core's limits on
peers per IP address, which would otherwise split the network after four.
A transaction that misses a block is included later only once it is updated
to the new tip. `neptune-defi-wallet` updates and resubmits its own after each
block; with `--upgrade-proofs` the miners also update everyone's
(`--tx-proof-upgrading`).
