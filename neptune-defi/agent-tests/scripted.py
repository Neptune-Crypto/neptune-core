#!/usr/bin/env python3
"""A RegTest network of participants who pay each other and trade on SOFuN.

Every participant runs neptune-defi, which runs neptune-core, and
neptune-defi-wallet; miners and bidders also run neptune-sofun. All of them run
on this machine, each with its own ports and data directory under the run
directory. Participants join and leave as the schedule says, and do everything
through neptune-defi-wallet-cli, without typing. The schedule comes from the
seed, so a seed gives the same run again.

The run writes, in the run directory:
  events.jsonl     each step: what the participant meant to do, the command,
                   its exit code and what it printed;
  snapshots.jsonl  each online participant's status and balance after a block;
  summary.md       who did what, and the run's own checks;
  for-review.md    the events in words, for an LLM to read;
  logs/            what each process printed.

Usage: scripted.py [--participants N] [--ticks N] [--seed N] [--run-dir DIR]
"""

import argparse
import atexit
import json
import os
import random
import re
import resource
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
# Set from --profile. A debug build of neptune-core overflows a thread's stack
# when it mines, so the release build is the default.
BIN = REPO / "target" / "release"
NETWORK = "regtest"

# Made-up expenses, for payments.
EXPENSES = [
    "pizza", "the taxi", "concert tickets", "groceries", "a birthday present",
    "the electricity bill", "coffee", "a used bicycle", "the plumber",
    "half of the rent", "a book", "dinner", "the parking fine", "bus fare",
]
NAMES = [
    "alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi",
    "ivan", "judy", "mallory", "niaj", "olivia", "peggy",
]


class Participant:
    """A person with a role, the processes they run, and what the run knows
    of them."""

    def __init__(self, run, index, name, roles):
        self.run = run
        self.name = name
        self.roles = roles
        self.data_dir = run.dir / name
        base = 21000 + 10 * index
        self.peer_port = base
        self.rpc_port = base + 1  # tarpc, for neptune-cli
        self.quic_port = base + 2
        self.tcp_port = base + 3
        self.json_rpc_port = base + 4
        self.plugin_port = base + 5
        self.wallet_port = base + 6
        self.processes = []
        self.online = False
        self.address = None
        self.connected_sofun = False
        # A miner takes a bid if it offers at least this many vNPT per
        # time-locked NPT. Each miner picks its own.
        self.min_offer = round(run.random.uniform(0.3, 0.9), 2)
        self.sent = []  # ids of transactions sent
        self.bids = []  # numbers of bids placed

    def dead(self):
        """The processes that stopped by themselves, with the end of their
        logs."""
        return [process for process in self.processes if process.poll() is not None]

    def multiaddress(self):
        return f"/ip4/127.0.0.1/tcp/{self.tcp_port}"

    def spawn(self, program, args, log):
        log_file = open(self.run.dir / "logs" / f"{self.name}-{log}.log", "ab")
        process = subprocess.Popen(
            [str(BIN / program), *args],
            stdin=subprocess.DEVNULL,
            stdout=log_file,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        self.processes.append(process)
        return process

    def start(self, peer):
        """Start the processes, with `peer`, a participant online, to dial."""
        self.data_dir.mkdir(exist_ok=True)
        args = [
            "--network", NETWORK,
            "--data-dir", str(self.data_dir),
            f"--peer-port={self.peer_port}",
            f"--rpc-port={self.rpc_port}",
            f"--quic-port={self.quic_port}",
            f"--tcp-port={self.tcp_port}",
            f"--listen-rpc=127.0.0.1:{self.json_rpc_port}",
            f"--plugin-listen=127.0.0.1:{self.plugin_port}",
        ]
        if peer is not None:
            args.append(f"--peer={peer.multiaddress()}")
        # Every node is on 127.0.0.1, and neptune-core takes at most 4 peers
        # from one IP address by default, which would split the network.
        args += [
            "--max-connections-per-ip=100", "--max-connections-per-prefix=100",
            "--max-connection-attempts-per-ip-per-minute=1000",
        ]
        if "miner" in self.roles:
            # By default a block merges one transaction from the mempool, which
            # leaves most of them waiting.
            args.append("--max-num-compose-mergers=8")
            args += ["--tx-proving-capability=singleproof", "--min-gobbling-fee=0"]
            # A transaction that misses a block must be updated to the new
            # tip before a block can include it. neptune-defi-wallet updates
            # its own; with --upgrade-proofs the miners update everyone's.
            if UPGRADE_PROOFS:
                args.append("--tx-proof-upgrading")
        self.spawn("neptune-defi", args, "node")
        wait_for_port(self.plugin_port, f"{self.name}'s neptune-defi")
        wait_for_port(self.json_rpc_port, f"{self.name}'s neptune-core")
        self.spawn(
            "neptune-defi-wallet",
            [
                "--network", NETWORK,
                "--data-dir", str(self.data_dir),
                f"--plugin-address=127.0.0.1:{self.plugin_port}",
                f"--port={self.wallet_port}",
            ],
            "wallet",
        )
        wait_for_port(self.wallet_port, f"{self.name}'s neptune-defi-wallet")
        # The wallet listens a moment before it writes its cookie.
        cookie = self.data_dir / NETWORK / "defi-wallet" / ".cookie"
        for _ in range(100):
            if cookie.exists():
                break
            time.sleep(0.1)
        self.online = True
        if self.address is None:
            self.address = self.cli("receive", intent="ask for an address to share").output.strip()
        if "miner" in self.roles or "bidder" in self.roles:
            if not self.connected_sofun:
                self.cli("connect", "sofun", intent="connect neptune-sofun")
                # The script cannot approve each bid by typing, so it lets
                # neptune-sofun spend without asking. The agents' run asks.
                self.cli("always-allow", "sofun", intent="let neptune-sofun spend without asking")
                self.connected_sofun = True
            args = [
                "--network", NETWORK,
                "--data-dir", str(self.data_dir),
                f"--plugin-address=127.0.0.1:{self.plugin_port}",
            ]
            if "miner" in self.roles:
                args.append(f"--min-offer={self.min_offer}")
            self.spawn("neptune-sofun", args, "sofun")
        self.run.event(self, "join", "comes online", None, 0, "")

    def stop(self):
        """Stop the processes, the last started first."""
        for process in reversed(self.processes):
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
            # neptune-defi's neptune-core can outlive it a moment, holding the
            # database locks, so wait until the whole group is gone.
            deadline = time.time() + 30
            while time.time() < deadline:
                try:
                    os.killpg(process.pid, 0)
                except ProcessLookupError:
                    break
                time.sleep(0.2)
            else:
                os.killpg(process.pid, signal.SIGKILL)
        self.processes = []
        if self.online:
            self.online = False
            self.run.event(self, "leave", "goes offline", None, 0, "")

    def cli(self, *args, intent, typed=None, quiet=False, expect=0):
        """Run neptune-defi-wallet-cli with `args`, typing `typed`, and log it
        as an event that means `intent`, which exits with `expect` if all goes
        as planned."""
        command = [
            str(BIN / "neptune-defi-wallet-cli"),
            "--network", NETWORK,
            "--data-dir", str(self.data_dir),
            f"--port={self.wallet_port}",
            *args,
        ]
        result = subprocess.run(
            command, input=typed or "", capture_output=True, text=True, timeout=300
        )
        output = result.stdout + result.stderr
        if not quiet:
            shown = ["neptune-defi-wallet-cli", *args]
            self.run.event(self, "command", intent, shown, result.returncode, output, expect)
        return Result(result.returncode, output)

    def pending(self):
        """The ids of the transactions of this participant's that are not
        confirmed yet, nor failed."""
        history = self.cli("history", intent="", quiet=True).output
        found = re.findall(r"^  ([0-9a-f]{80})\n(?:.*\n)*?\s+status: (\w+)", history, re.M)
        return [id for id, status in found if status in ("queued", "proving", "submitted")]

    def wait_submitted(self, id, patience=120):
        """Wait until the wallet has proven the transaction `id` and given it
        to the node."""
        deadline = time.time() + patience
        while time.time() < deadline:
            history = self.cli("history", intent="", quiet=True).output
            found = re.search(rf"{id}\n(?:.*\n)*?\s+status: (\w+)", history)
            if found and found.group(1) not in ("queued", "proving"):
                return
            time.sleep(0.5)
        self.run.failures.append(f"{self.name}'s transaction {id[:16]}... was not submitted in time")

    def status(self):
        output = self.cli("status", intent="", quiet=True).output
        return {
            key: value.strip()
            for key, value in re.findall(r"^([a-z ]+):\s+(.*)$", output, re.M)
        }

    def neptune_cli(self, *args):
        result = subprocess.run(
            [str(BIN / "neptune-cli"), f"--port={self.rpc_port}",
             "--data-dir", str(self.data_dir), *args],
            capture_output=True, text=True, timeout=120, preexec_fn=big_stack,
        )
        return result.stdout + result.stderr

    def mempool(self):
        """The ids of the transactions in this participant's node's mempool."""
        return set(re.findall(r"[0-9a-f]{80}", self.neptune_cli("list-mempool-transaction-ids")))

    def mine(self):
        """Mine one block, with neptune-cli, which speaks to neptune-core over
        tarpc. RegTest proof of work is mocked, so this takes a moment."""
        waiting = len(self.mempool())
        result = subprocess.run(
            [
                str(BIN / "neptune-cli"),
                f"--port={self.rpc_port}",
                "--data-dir", str(self.data_dir),
                "mine-blocks-to-wallet", "1",
            ],
            capture_output=True, text=True, timeout=300,
            preexec_fn=big_stack,
        )
        output = f"mempool before: {waiting} transactions\n" + result.stdout + result.stderr
        # neptune-cli exits with 0 even when it cannot reach the node, so its
        # words decide too.
        succeeded = result.returncode == 0 and "completed successfully" in output
        if result.returncode == 0 and not succeeded:
            self.run.failures.append(
                f"neptune-cli exited with 0 but did not mine: {output.strip()}"
            )
        self.run.event(
            self, "mine", "mines a block", ["neptune-cli", "mine-blocks-to-wallet", "1"],
            0 if succeeded else (result.returncode or 1), output,
        )
        return succeeded


class Result:
    def __init__(self, code, output):
        self.code = code
        self.output = output

    def ok(self):
        return self.code == 0

    def field(self, name):
        found = re.search(rf"^\s*{re.escape(name)}:\s+(.*)$", self.output, re.M)
        return found.group(1).strip() if found else None


class Run:
    def __init__(self, args):
        self.random = random.Random(args.seed)
        self.dir = Path(args.run_dir).resolve()
        if self.dir.exists():
            shutil.rmtree(self.dir)
        (self.dir / "logs").mkdir(parents=True)
        self.events = open(self.dir / "events.jsonl", "w")
        self.snapshots = open(self.dir / "snapshots.jsonl", "w")
        self.height = 0
        self.failures = []
        count = max(3, min(args.participants, len(NAMES)))
        self.people = []
        for index in range(count):
            # The first is a miner who also pays the others to begin with; the
            # rest are miners, bidders and spenders in turn.
            roles = [["miner", "spender"], ["bidder", "spender"], ["spender"]][index % 3]
            if index == 0:
                roles = ["miner", "spender"]
            self.people.append(Participant(self, index, NAMES[index], roles))
        atexit.register(self.stop_all)

    def event(self, who, kind, intent, command, code, output, expect=0):
        record = {
            "time": round(time.time(), 2),
            "height": self.height,
            "who": who.name,
            "kind": kind,
            "intent": intent,
            "command": command,
            "exit": code,
            "expected exit": expect,
            "output": output,
        }
        self.events.write(json.dumps(record) + "\n")
        self.events.flush()
        print(f"[{self.height:>4}] {who.name:<8} {intent}" + ("" if code == expect else f"  (exit {code})"))

    def online(self, role=None):
        return [p for p in self.people if p.online and (role is None or role in p.roles)]

    def stop_all(self):
        for person in self.people:
            person.stop()

    def block(self):
        """Have a miner who is online mine a block, then wait until every
        online wallet has it."""
        miners = self.online("miner")
        if not miners:
            return
        miner = self.random.choice(miners)
        # Time for transactions to reach the miners. The wallet's id of a
        # transaction is not the node's, so the script cannot look for it in a
        # mempool; it waits instead.
        time.sleep(2)
        mined = miner.mine()
        # neptune-cli gives up on a block that takes longer than its deadline,
        # though the node may mine it after all, so the miner's node says.
        deadline = time.time() + 30
        while True:
            height = int(miner.status().get("node at", "0"))
            if height > self.height or time.time() > deadline:
                break
            time.sleep(0.5)
        if height <= self.height:
            self.failures.append(f"{miner.name} could not mine at height {self.height}")
            return
        if not mined:
            self.failures.append(
                f"neptune-cli said {miner.name} did not mine at height {self.height}, "
                "but the node did"
            )
        self.height = height
        self.wait_until_caught_up()
        for person in self.online():
            balance = person.cli("balance", intent="", quiet=True).output
            record = {"height": self.height, "who": person.name,
                      "status": person.status(), "balance": balance}
            self.snapshots.write(json.dumps(record) + "\n")
        self.snapshots.flush()

    def wait_until_caught_up(self, patience=120):
        deadline = time.time() + patience
        for person in self.online():
            while True:
                status = person.status()
                at = int(status.get("wallet at", "0") or "0")
                if at >= self.height and status.get("caught up") == "yes":
                    break
                if time.time() > deadline:
                    self.failures.append(
                        f"{person.name}'s wallet did not reach height {self.height}: {status}"
                    )
                    break
                time.sleep(0.5)

    # The steps of the schedule.

    def pay(self):
        payers = [p for p in self.online("spender") if p.address]
        if not payers:
            return
        payer = self.random.choice(payers)
        others = [p for p in self.people if p is not payer and p.address]
        count = 1 if self.random.random() < 0.8 else min(3, len(others))
        payees = self.random.sample(others, count)
        expense = self.random.choice(EXPENSES)
        pairs = []
        words = []
        for payee in payees:
            amount = round(self.random.uniform(0.1, 8), 2)
            pairs += [payee.address, str(amount)]
            words.append(f"{amount} NPT to {payee.name}")
        intent = f"pays {' and '.join(words)} for {expense}"
        # First the overview, declined, so that it is in the log; then the
        # payment itself.
        payer.cli("send", *pairs, intent=f"looks at what it costs to pay for {expense}, and declines",
                  typed="n\n", expect=1)
        sent = payer.cli("send", *pairs, "--yes", intent=intent)
        if sent.ok():
            payer.sent.append(sent.field("id"))
            payer.wait_submitted(sent.field("id"))

    def bid(self):
        bidders = self.online("bidder")
        if not bidders:
            return
        bidder = self.random.choice(bidders)
        choice = self.random.random()
        if choice < 0.6 or not bidder.bids:
            # A bid offers vNPT for half a block's subsidy, time-locked. Its
            # price is arbitrary, so miners take some and leave others.
            amount = round(self.random.uniform(5, 60), 1)
            placed = bidder.cli("dapp", "--yes", "sofun", "bid_place", str(amount),
                                intent=f"bids {amount} vNPT on SOFuN")
            if placed.ok():
                bidder.bids.append(len(bidder.bids))
        elif choice < 0.8:
            bidder.cli("dapp", "sofun", "bid_list", intent="looks at their bids")
        elif choice < 0.9:
            bid = self.random.choice(bidder.bids)
            bidder.cli("dapp", "sofun", "bid_cancel", str(bid), intent=f"cancels bid {bid}")
        else:
            bid = self.random.choice(bidder.bids)
            bidder.cli("dapp", "sofun", "bid_claim", str(bid),
                       intent=f"tries to claim bid {bid}, though it may not be released yet")

    def look(self):
        person = self.random.choice(self.online())
        what = self.random.choice(["balance", "history", "status", "pending", "accounts"])
        person.cli(what, intent=f"checks their {what}")

    def consolidate(self):
        person = self.random.choice(self.online())
        person.cli("consolidate", "--yes", intent="joins their UTXOs into one")

    def churn(self):
        """Someone leaves, or someone who left comes back. The first miner
        stays, so that there is always someone to dial."""
        offline = [p for p in self.people if not p.online]
        movable = [p for p in self.online() if p is not self.people[0]]
        if offline and (self.random.random() < 0.5 or not movable):
            person = self.random.choice(offline)
            person.start(self.random.choice(self.online()))
            self.wait_until_caught_up()
        elif movable and len(movable) > 2:
            self.random.choice(movable).stop()

    # The run.

    def start(self):
        first = self.people[0]
        first.start(None)
        # The first miner mines enough to pay everyone else something.
        for _ in range(12):
            self.block()
        for person in self.people[1:]:
            person.start(first)
        self.wait_until_caught_up()
        # One transaction pays at most what a few block rewards hold, so the
        # handout goes to four people at a time, a block apart.
        others = self.people[1:]
        for start in range(0, len(others), 4):
            pairs = []
            for person in others[start:start + 4]:
                pairs += [person.address, "60"]
            handout = first.cli("send", *pairs, "--yes",
                                intent="hands out 60 NPT each to begin with")
            if not handout.ok():
                sys.exit(f"the handout failed: {handout.output}")
            first.wait_submitted(handout.field("id"))
            self.block()

    def play(self, ticks):
        steps = [
            (self.pay, 40), (self.block, 22), (self.bid, 18), (self.look, 10),
            (self.churn, 6), (self.consolidate, 4),
        ]
        functions, weights = zip(*steps)
        for _ in range(ticks):
            self.random.choices(functions, weights)[0]()
            self.check_alive()


    def check_alive(self):
        """Report a process that stopped by itself, and take its participant
        offline, so that the run goes on without it."""
        for person in self.online():
            for process in person.dead():
                log = " ".join(Path(process.args[0]).name.split())
                self.failures.append(
                    f"{person.name}'s {log} stopped by itself with code {process.returncode}"
                )
                self.event(person, "crash", f"{log} stopped by itself", None,
                           process.returncode, "")
            if person.dead():
                person.stop()

    def serve(self):
        """Keep the network going for people at the keyboard, such as agents:
        give each participant a GNU screen window of 80 by 24 that runs `ui`, write down
        everyone's address, and mine a block every 20 seconds, until the file
        `stop` appears in the run directory."""
        addresses = {person.name: person.address for person in self.people}
        (self.dir / "addresses.json").write_text(json.dumps(addresses, indent=2))
        for person in self.people:
            command = " ".join([
                str(BIN / "neptune-defi-wallet-cli"), "--network", NETWORK,
                "--data-dir", str(person.data_dir), f"--port={person.wallet_port}", "ui",
            ])
            subprocess.run(
                ["screen", "-dmS", f"ui-{person.name}", "-h", "0", "bash", "-c",
                 f"while true; do {command}; echo; echo \"The wallet's screen closed. Press Enter to open it again.\"; read; done"],
                check=True,
            )
        (self.dir / "ready").write_text("serving\n")
        print(f"Serving; touch {self.dir / 'stop'} to end.")
        last = time.time()
        while not (self.dir / "stop").exists():
            time.sleep(1)
            if time.time() - last >= 20:
                self.block()
                self.check_alive()
                last = time.time()
        for person in self.people:
            subprocess.run(["screen", "-S", f"ui-{person.name}", "-X", "quit"])

    def finish(self):
        for person in self.people:
            if not person.online:
                person.start(self.people[0])
        self.wait_until_caught_up()
        # Blocks until what was sent is confirmed, or ten of them.
        for _ in range(10):
            if not any(person.pending() for person in self.people):
                break
            self.block()
        self.check()
        self.write_summary()
        self.write_for_review()

    def check(self):
        for person in self.people:
            history = person.cli("history", intent="looks at their history at the end").output
            for sent in person.sent:
                block = re.search(
                    rf"{re.escape(sent or '?')}.*?status: (\w+)", history, re.S
                )
                if sent and (block is None or block.group(1) != "confirmed"):
                    self.failures.append(f"{person.name}'s transaction {sent[:16]}... is not confirmed")
        events = [json.loads(line) for line in open(self.dir / "events.jsonl")]
        failed = [event for event in events if event["exit"] != event["expected exit"]]
        self.failed_commands = failed

    def write_summary(self):
        lines = ["# Summary", ""]
        for person in self.people:
            lines.append(
                f"- {person.name}: {', '.join(person.roles)}"
                + (f", takes bids at {person.min_offer} vNPT per NPT or more" if "miner" in person.roles else "")
                + f"; sent {len(person.sent)} transactions, placed {len(person.bids)} bids"
            )
        lines += ["", f"Blocks mined: {self.height}", "", "## Checks", ""]
        if self.failures:
            lines += [f"- FAILED: {failure}" for failure in self.failures]
        else:
            lines.append("- passed: every transaction sent is confirmed, and every wallet caught up")
        lines += ["", "## Commands that failed", ""]
        for event in self.failed_commands:
            lines.append(f"- {event['who']}, at height {event['height']}: {event['intent']} -> exit {event['exit']}: "
                         + event["output"].strip().replace("\n", " / ")[:300])
        (self.dir / "summary.md").write_text("\n".join(lines) + "\n")

    def write_for_review(self):
        lines = [
            "# A RegTest run of neptune-defi-wallet, for review",
            "",
            "Below is everything the participants did, in order, with what the",
            "command-line client said back. Read it as a careful user would.",
            "List anything that looks wrong (amounts that do not add up, payments",
            "that do not arrive, errors that should not happen) and anything that",
            "would confuse a user (unclear messages, surprising behaviour). For",
            "each, quote the lines it rests on.",
            "",
        ]
        lines += (self.dir / "summary.md").read_text().splitlines()
        lines += ["", "## Events", ""]
        for line in open(self.dir / "events.jsonl"):
            event = json.loads(line)
            if event["kind"] in ("join", "leave"):
                lines.append(f"- [{event['height']}] {event['who']} {event['intent']}")
                continue
            lines.append(f"- [{event['height']}] {event['who']} {event['intent']}: "
                         f"`{' '.join(shorten(word) for word in event['command'] or [])}`, exit {event['exit']}")
            output = event["output"].strip()
            if output:
                lines += ["  ```"] + [f"  {shorten(l)}" for l in output.splitlines()[:25]] + ["  ```"]
        (self.dir / "for-review.md").write_text("\n".join(lines) + "\n")


def shorten(text):
    """An address shortened to its ends, so that the log stays readable."""
    return re.sub(r"(nolga\w1\w{16})\w{40,}(\w{16})", r"\1...\2", text)


def big_stack():
    """A stack of 256 MiB for a child process. A debug build of neptune-cli
    overflows the default 8 MiB stack, even for --help."""
    resource.setrlimit(resource.RLIMIT_STACK, (256 << 20, resource.RLIM_INFINITY))


def wait_for_port(port, what, patience=120):
    deadline = time.time() + patience
    while time.time() < deadline:
        with socket.socket() as probe:
            if probe.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.3)
    sys.exit(f"{what} did not open port {port}")


UPGRADE_PROOFS = False


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--participants", type=int, default=10)
    parser.add_argument("--ticks", type=int, default=200)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--run-dir", default=str(REPO / "target" / "agent-tests" / "scripted"))
    parser.add_argument("--profile", default="release", choices=["release", "debug"])
    parser.add_argument("--serve", action="store_true",
                        help="after the start, serve a `ui` for each participant instead of the schedule")
    parser.add_argument("--upgrade-proofs", action="store_true",
                        help="have the miners update others' transactions to each new tip")
    args = parser.parse_args()
    global BIN, UPGRADE_PROOFS
    UPGRADE_PROOFS = args.upgrade_proofs
    BIN = REPO / "target" / args.profile
    for program in ["neptune-defi", "neptune-core", "neptune-defi-wallet",
                    "neptune-sofun", "neptune-defi-wallet-cli", "neptune-cli"]:
        if not (BIN / program).exists():
            sys.exit(f"{BIN / program} is missing; build the workspace's binaries first")
    run = Run(args)
    run.start()
    if args.serve:
        run.serve()
    else:
        run.play(args.ticks)
    run.finish()
    run.stop_all()
    print(f"\nWritten to {run.dir}: summary.md, for-review.md, events.jsonl, snapshots.jsonl")
    sys.exit(1 if run.failures else 0)


if __name__ == "__main__":
    main()
