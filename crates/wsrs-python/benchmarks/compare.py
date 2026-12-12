"""Compare the WebSocket protocol engines of wsrs, websockets and wsproto.

All three are Sans-I/O, so each scenario joins a client and a server of one
library in memory, after the opening handshake, and each side reads its
peer's writes in pieces of at most 64 KiB, as from a socket: the numbers are
what the protocol work costs one core, with no sockets, TLS or event loop.
Each side does what an application on top of the library would do: hand
over and take whole messages as str or bytes. websockets leaves encoding and
decoding text and assembling a message from its frames to the layer above
its Sans-I/O protocol, and wsproto delivers a message in the pieces that
arrived, so their sides do that work here as that layer would. Before
timing, every scenario checks that the three libraries deliver the same
messages and, without compression, write the same number of bytes.

The scenarios follow the performance cases of the Autobahn|TestSuite
(https://github.com/crossbario/autobahn-testsuite), the conformance suite
WebSocket libraries are measured against. Message rates and latency come
from echoing one message at a time, the client's text message sent back by
the server, as cases 9.7.2 (16 bytes) and 9.7.5 (1 KiB) do; another echoes a
1 KiB JSON text with permessage-deflate (RFC 7692), as section 12 does with
the default offer, and another writes 100 messages of 16 bytes at once, as a
busy stream delivers them. Bulk transfer sends one 1 MiB message, binary as
in case 9.2.3 and text as in case 9.1.3, from the client, which masks it
(RFC 6455 section 5.3), and from the server, which does not.

Timing uses pyperf as its documentation advises
(https://pyperf.readthedocs.io/en/latest/run_benchmark.html): 20 worker
processes, each calibrated to values of at least 100 ms, with one warm-up
value discarded and three kept; rates are the inverse of the mean. Latency
percentiles come from timing each echo of a separate run after a warm-up,
with the garbage collector enabled so its pauses reach the tail, the median
of five runs. Memory per idle connection is the growth in resident memory
over 10,000 connected pairs that finished one echo, which counts wsrs's
Rust allocations too, the median of three fresh processes. Run on an idle
machine (on Linux, after `python -m pyperf system tune`), and quote numbers
only with the environment they record.

    uv run --no-sync python crates/wsrs-python/benchmarks/compare.py --readme
"""

from __future__ import annotations

import gc
import importlib.metadata
import json
import statistics
import subprocess
import sys
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from time import perf_counter

import environment
import psutil
import pyperf
import render_results
import wsrs
from websockets.extensions.permessage_deflate import PerMessageDeflate
from websockets.frames import Opcode
from websockets.protocol import Protocol, Side
from wsproto.connection import Connection as WSProtoConnection
from wsproto.connection import ConnectionType
from wsproto.events import BytesMessage, TextMessage
from wsproto.extensions import PerMessageDeflate as WSProtoDeflate

README = Path(__file__).parents[3] / "README.md"
Message = str | bytes

READ_SIZE = 65_536
KiB, MiB = 1024, 1024 * 1024
BATCH = 100
IDLE_PAIRS = 10_000

SHORT_TEXT = "Hello, world! #1"
# A JSON document as an API pushes it, cut to 1 KiB.
JSON_TEXT = json.dumps(
    [
        {"id": index, "name": f"item-{index}", "price": index * 1.25}
        for index in range(40)
    ]
)[:KiB]
LONG_TEXT = (JSON_TEXT * (MiB // KiB))[:MiB]
LONG_BINARY = bytes(MiB)


def reads(pending: Iterable[bytes]) -> Iterator[bytes]:
    """Group writes into reads of at most READ_SIZE, as a socket returns them."""
    batch: list[bytes] = []
    size = 0
    for write in pending:
        if batch and size + len(write) > READ_SIZE:
            yield batch[0] if len(batch) == 1 else b"".join(batch)
            batch, size = [], 0
        if len(write) > READ_SIZE:
            for offset in range(0, len(write), READ_SIZE):
                yield write[offset : offset + READ_SIZE]
            continue
        batch.append(write)
        size += len(write)
    if batch:
        yield batch[0] if len(batch) == 1 else b"".join(batch)


@dataclass(frozen=True)
class Workload:
    """The messages one side writes at once, and whether the server echoes."""

    messages: tuple[Message, ...]
    from_server: bool = False
    echo: bool = False
    compress: bool = False


# ---- one client and one server of one library, joined in memory


class Pair:
    """A connected client and server; subclasses speak one library."""

    def __init__(self, workload: Workload) -> None:
        self.workload = workload
        self.to_server: list[bytes] = []
        self.to_client: list[bytes] = []
        self.wire = 0
        # Messages the server received, their size; the client's, theirs.
        self.received = [0, 0, 0, 0]

    def exchange(self) -> None:
        """Write the workload's messages and move bytes both ways until done."""
        workload = self.workload
        sender, out = (
            (self.server, self.to_client)
            if workload.from_server
            else (self.client, self.to_server)
        )
        for message in workload.messages:
            self.send(out, sender, message)
        while self.to_server or self.to_client:
            self.deliver(at_server=True)
            self.deliver(at_server=False)

    def deliver(self, *, at_server: bool) -> None:
        pending = self.to_server if at_server else self.to_client
        if not pending:
            return
        destination = self.server if at_server else self.client
        self.wire += sum(map(len, pending))
        writes = pending[:]
        pending.clear()
        for read in reads(writes):
            destination.receive_data(read)
            self.drain(destination, at_server)

    def message(self, message: Message, at_server: bool) -> None:
        received = self.received
        received[0 if at_server else 2] += 1
        received[1 if at_server else 3] += len(message)
        if at_server and self.workload.echo:
            self.send(self.to_client, self.server, message)

    def send(self, out: list[bytes], connection, message: Message) -> None:
        raise NotImplementedError

    def drain(self, connection, at_server: bool) -> None:
        raise NotImplementedError


class SorrelbyPair(Pair):
    def __init__(self, workload: Workload) -> None:
        deflate = wsrs.DeflateParams() if workload.compress else None
        self.client = wsrs.Connection(wsrs.Role.CLIENT, deflate=deflate)
        self.server = wsrs.Connection(wsrs.Role.SERVER, deflate=deflate)
        super().__init__(workload)

    def send(self, out, connection, message) -> None:
        if isinstance(message, str):
            connection.send_text(message)
        else:
            connection.send_binary(message)
        out.append(connection.data_to_send())

    def drain(self, connection, at_server: bool) -> None:
        # The workloads send data messages only, each one whole.
        for event in connection.events():
            self.message(event.data, at_server)


class WebsocketsPair(Pair):
    def __init__(self, workload: Workload) -> None:
        self.client = Protocol(Side.CLIENT)
        self.server = Protocol(Side.SERVER)
        if workload.compress:
            for peer in (self.client, self.server):
                peer.extensions = [PerMessageDeflate(False, False, 15, 15)]
        super().__init__(workload)
        # Each side's fragments of the message being received, and its type.
        self.fragments: dict[bool, list[bytes]] = {True: [], False: []}
        self.text = {True: False, False: False}

    def send(self, out, connection, message) -> None:
        if isinstance(message, str):
            connection.send_text(message.encode())
        else:
            connection.send_binary(message)
        out.extend(connection.data_to_send())

    def drain(self, connection, at_server: bool) -> None:
        fragments = self.fragments[at_server]
        for frame in connection.events_received():
            if frame.opcode is not Opcode.CONT:
                self.text[at_server] = frame.opcode is Opcode.TEXT
            fragments.append(frame.data)
            if not frame.fin:
                continue
            data = fragments[0] if len(fragments) == 1 else b"".join(fragments)
            fragments.clear()
            self.message(data.decode() if self.text[at_server] else data, at_server)


class WSProtoPair(Pair):
    def __init__(self, workload: Workload) -> None:
        client_extensions, server_extensions = [], []
        if workload.compress:
            client, server = WSProtoDeflate(), WSProtoDeflate()
            client.finalize("")
            server.accept("")
            client_extensions, server_extensions = [client], [server]
        self.client = WSProtoConnection(ConnectionType.CLIENT, client_extensions)
        self.server = WSProtoConnection(ConnectionType.SERVER, server_extensions)
        super().__init__(workload)
        self.pieces: dict[bool, list[Message]] = {True: [], False: []}

    def send(self, out, connection, message) -> None:
        event = (
            TextMessage(data=message)
            if isinstance(message, str)
            else BytesMessage(data=message)
        )
        out.append(connection.send(event))

    def drain(self, connection, at_server: bool) -> None:
        pieces = self.pieces[at_server]
        for event in connection.events():
            pieces.append(event.data)
            if not event.message_finished:
                continue
            data = pieces[0] if len(pieces) == 1 else pieces[0][:0].join(pieces)
            pieces.clear()
            self.message(data, at_server)


STACKS: dict[str, type[Pair]] = {
    "wsrs": SorrelbyPair,
    "websockets": WebsocketsPair,
    "wsproto": WSProtoPair,
}


# ---- what each scenario runs


def time_exchanges(loops: int, pair: Pair) -> float:
    start = perf_counter()
    for _ in range(loops):
        pair.exchange()
    return perf_counter() - start


@dataclass(frozen=True)
class Scenario:
    """A timed workload and how its mean time per loop becomes a metric."""

    name: str
    metric: str
    rate: float  # the metric is rate / mean seconds per loop
    workload: Workload
    latency: bool = False


def echo(name: str, *messages: Message, **options) -> Scenario:
    workload = Workload(messages, echo=True, **options)
    return Scenario(name, "messages/s", len(messages), workload, len(messages) == 1)


def transfer(name: str, message: Message, *, from_server: bool) -> Scenario:
    size = len(message)
    workload = Workload((message,), from_server=from_server)
    return Scenario(name, "Gbit/s", size * 8 / 1e9, workload)


SCENARIOS = (
    echo("echo, 16 B text", SHORT_TEXT),
    echo("echo, 1 KiB text", JSON_TEXT),
    echo("echo, 1 KiB text, compressed", JSON_TEXT, compress=True),
    echo(f"echo, 16 B text, {BATCH} at once", *(SHORT_TEXT,) * BATCH),
    transfer("1 MiB binary, client to server", LONG_BINARY, from_server=False),
    transfer("1 MiB binary, server to client", LONG_BINARY, from_server=True),
    transfer("1 MiB text, client to server", LONG_TEXT, from_server=False),
)


def run(pair: Pair, count: int) -> None:
    for _ in range(count):
        pair.exchange()


def check_workloads() -> None:
    """Verify the libraries deliver the same messages and write the same bytes."""
    for scenario in SCENARIOS:
        workload = scenario.workload
        count = len(workload.messages) * 2
        size = sum(map(len, workload.messages)) * 2
        if workload.echo:
            expected = [count, size, count, size]
        elif workload.from_server:
            expected = [0, 0, count, size]
        else:
            expected = [count, size, 0, 0]
        wire = set()
        for name, kind in STACKS.items():
            pair = kind(workload)
            run(pair, 2)
            assert pair.received == expected, (scenario.name, name, pair.received)
            wire.add(pair.wire)
        # Compressors may emit different DEFLATE blocks for the same input.
        assert workload.compress or len(wire) == 1, (scenario.name, wire)


# ---- the measurements that are not pyperf timings


def latency(kind: type[Pair], scenario: Scenario, count: int) -> dict[str, float]:
    """P50 and P99 of one echo, the median of five runs."""
    runs = []
    for _ in range(5):
        pair = kind(scenario.workload)
        run(pair, count // 10)  # warm-up
        latencies = []
        for _ in range(count):
            start = perf_counter()
            pair.exchange()
            latencies.append(perf_counter() - start)
        quantiles = statistics.quantiles(latencies, n=100)
        runs.append({"P50 µs": quantiles[49] * 1e6, "P99 µs": quantiles[98] * 1e6})
    return {
        metric: statistics.median(run[metric] for run in runs) for metric in runs[0]
    }


IDLE = Workload((SHORT_TEXT,), echo=True)


def idle_memory(stack: str) -> None:
    """Print the KiB of resident memory one idle connection adds, in this process."""
    kind = STACKS[stack]
    process = psutil.Process()
    kind(IDLE).exchange()
    gc.collect()
    before = process.memory_info().rss
    held = []
    for _ in range(IDLE_PAIRS):
        pair = kind(IDLE)
        pair.exchange()
        held += (pair.client, pair.server)
    del pair
    gc.collect()
    print((process.memory_info().rss - before) / len(held) / 1024)


def memory(stack: str) -> dict[str, float]:
    """The median of three fresh processes, so no earlier scenario's heap counts."""
    command = [sys.executable, __file__, "--idle-memory", stack]
    runs = [
        float(
            subprocess.run(command, capture_output=True, check=True, text=True).stdout
        )
        for _ in range(3)
    ]
    return {"KiB/connection": statistics.median(runs)}


# ---- the run


def versions() -> dict[str, str]:
    return {name: importlib.metadata.version(name) for name in STACKS}


def main() -> None:
    def add_cmdline_args(command: list[str], args) -> None:
        if args.stack:
            command.extend(("--stack", args.stack))
        if args.only:
            command.extend(("--only", args.only))

    runner = pyperf.Runner(add_cmdline_args=add_cmdline_args)
    parser = runner.argparser
    parser.description = __doc__.splitlines()[0]
    parser.add_argument(
        "--readme", action="store_true", help="write the tables into README.md"
    )
    parser.add_argument(
        "--quick", action="store_true", help="3 processes and 10 ms values"
    )
    parser.add_argument("--stack", choices=tuple(STACKS), help="measure one only")
    parser.add_argument("--only", default="", help="scenarios whose name has this")
    args = runner.parse_args()
    # Any other option makes a partial run or changes pyperf's timing.
    if args.readme and sys.argv[1:] != ["--readme"]:
        sys.exit("--readme publishes a full run with pyperf's default timing only")
    if args.quick:
        args.processes, args.values, args.min_time = 3, 2, 0.01

    stacks = {name: kind for name, kind in STACKS.items() if args.stack in (None, name)}
    chosen = [scenario for scenario in SCENARIOS if args.only in scenario.name]
    if not args.worker:
        check_workloads()
        env = environment.collect(versions())
    means: dict[tuple[str, str], float] = {}
    for scenario in chosen:
        for stack, kind in stacks.items():
            benchmark = runner.bench_time_func(
                f"{scenario.name} / {stack}", time_exchanges, kind(scenario.workload)
            )
            if benchmark is not None and not args.worker:
                means[scenario.name, stack] = benchmark.mean()
    if args.worker:
        return

    rows = []
    count = 1000 if args.quick else 10_000
    for scenario in chosen:
        values = {
            stack: scenario.rate / means[scenario.name, stack] for stack in stacks
        }
        rows.append({"scenario": scenario.name, "metric": scenario.metric, **values})
        if scenario.latency:
            results = {
                stack: latency(kind, scenario, count) for stack, kind in stacks.items()
            }
            rows.extend(
                {
                    "scenario": scenario.name,
                    "metric": metric,
                    **{stack: results[stack][metric] for stack in stacks},
                }
                for metric in next(iter(results.values()))
            )
    if args.only in "idle connections":
        results = {stack: memory(stack) for stack in stacks}
        rows.append(
            {
                "scenario": "idle connections",
                "metric": "KiB/connection",
                **{stack: results[stack]["KiB/connection"] for stack in stacks},
            }
        )
    section = render_results.render({"environment": env, "results": rows})
    print(section, end="")
    if args.readme:
        readme = README.read_text(encoding="utf-8")
        README.write_text(
            render_results.replace_marked(readme, section), encoding="utf-8"
        )


if __name__ == "__main__":
    if sys.argv[1:2] == ["--idle-memory"]:
        idle_memory(sys.argv[2])
    else:
        main()
