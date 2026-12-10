import re
import sys
import sysconfig
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Event, Thread
from typing import Any

import pytest
import wsrs

FREE_THREADED = bool(sysconfig.get_config_var("Py_GIL_DISABLED"))
WORKERS = 8
CYCLES = 200

# With the GIL, threads rarely interleave inside one native call, so these
# tests would pass without exercising the shared-state paths they target.
free_threaded_only = pytest.mark.skipif(
    not FREE_THREADED, reason="requires free-threaded CPython"
)


def in_threads(work: Callable[[int], Any]) -> list[Any]:
    """The results of `work(worker)` run on `WORKERS` threads at once."""
    barrier = Barrier(WORKERS)

    def run(worker: int) -> Any:
        barrier.wait()
        return work(worker)

    with ThreadPoolExecutor(max_workers=WORKERS) as executor:
        futures = [executor.submit(run, worker) for worker in range(WORKERS)]
        return [future.result() for future in futures]


@free_threaded_only
def test_import_leaves_gil_disabled() -> None:
    assert not sys._is_gil_enabled()


@free_threaded_only
def test_extension_types_are_immortal_so_freeing_events_does_not_contend() -> None:
    types = [value for value in vars(wsrs._core).values() if isinstance(value, type)]

    assert {cls.__name__ for cls in types} >= {"Connection", "Text", "DeflateParams"}
    assert [cls for cls in types if not sys._is_immortal(cls)] == []


def test_independent_connections_share_one_deflate_configuration() -> None:
    # Each thread runs its own handshake and connections; what they share is
    # the module, the Deflate configuration and the parameters it leads to.
    shared = wsrs.Deflate(server_max_window_bits=10, client_no_context_takeover=True)
    params = wsrs.DeflateParams(
        server_max_window_bits=10, client_no_context_takeover=True
    )

    def exchange(worker: int) -> int:
        offer = wsrs.client_handshake(subprotocols=["chat"], deflate=shared)
        accepted = wsrs.server_handshake(
            offer.headers, subprotocols=["chat"], deflate=shared
        )
        verified = offer.verify(101, accepted.headers)
        assert accepted.deflate == verified.deflate == params
        # One side takes the shared parameters, the other its own copy.
        client = wsrs.Connection(wsrs.Role.CLIENT, deflate=verified.deflate)
        server = wsrs.Connection(wsrs.Role.SERVER, deflate=params)
        for cycle in range(CYCLES):
            identity = f"{worker}-{cycle}-" * (1 + cycle % 50)
            client.send_text("question-", fin=False)
            client.send_ping(identity[:100].encode())
            client.send_text(identity)
            server.receive_data(client.data_to_send())
            assert list(server.events()) == [
                wsrs.Ping(identity[:100].encode()),
                wsrs.Text("question-" + identity),
            ]
            answer = server.data_to_send()  # The Pong, before the reply.
            server.send_binary(b"answer-" + identity.encode())
            client.receive_data(answer + server.data_to_send())
            assert list(client.events()) == [
                wsrs.Pong(identity[:100].encode()),
                wsrs.Binary(b"answer-" + identity.encode()),
            ]
        client.close(1000, str(worker))
        server.receive_data(client.data_to_send())
        assert list(server.events()) == [wsrs.Close(1000, str(worker))]
        client.receive_data(server.data_to_send())
        assert list(client.events()) == [wsrs.Close(1000)]
        client.receive_eof()  # The server closes the transport first.
        assert client.state is server.state is wsrs.State.CLOSED
        return worker

    assert in_threads(exchange) == list(range(WORKERS))


def test_one_offer_is_verified_by_every_thread() -> None:
    offer = wsrs.client_handshake(subprotocols=["chat"], deflate=wsrs.Deflate())
    accepted = wsrs.server_handshake(
        offer.headers, subprotocols=["chat"], deflate=wsrs.Deflate()
    )
    wrong = accepted.headers[:2]

    def verify(_: int) -> list[tuple[str | None, wsrs.DeflateParams | None]]:
        results = []
        for _ in range(CYCLES):
            verified = offer.verify(101, accepted.headers)
            results.append((verified.subprotocol, verified.deflate))
            with pytest.raises(wsrs.InvalidResponse):
                offer.verify(101, wrong)
            assert offer.headers == accepted_from
        return results

    accepted_from = list(offer.headers)
    for results in in_threads(verify):
        assert results == [("chat", wsrs.DeflateParams())] * CYCLES


@free_threaded_only
def test_shared_connection_serializes_or_raises(
    frame: Callable[..., bytes], frames: Callable[[bytes], list[tuple[int, bytes]]]
) -> None:
    # A Connection is not thread-safe: a call that overlaps another either
    # runs after it or raises PyO3's borrow RuntimeError, without losing or
    # repeating a message.
    server = wsrs.Connection(wsrs.Role.SERVER)
    borrow_error = re.compile(r"Already (mutably )?borrowed")
    refused = [0] * WORKERS

    def call(worker: int, method: Callable[..., Any], *arguments: object) -> Any:
        while True:
            try:
                return method(*arguments)
            except RuntimeError as error:
                assert borrow_error.fullmatch(str(error))
                refused[worker] += 1

    def work(worker: int) -> tuple[list[object], bytes]:
        received: list[object] = []
        sent = b""
        for cycle in range(CYCLES):
            token = f"{worker:02d}-{cycle:04d}"
            call(worker, server.receive_data, frame(0x81, token.encode()))
            # Each step of the iterator is one call that may be refused.
            events = server.events()
            while (event := call(worker, next, events, None)) is not None:
                received.append(event)
            call(worker, server.send_text, token)
            sent += call(worker, server.data_to_send)
            assert call(worker, lambda: server.state) is wsrs.State.OPEN
        return received, sent

    results = in_threads(work)
    tokens = sorted(f"{w:02d}-{c:04d}" for w in range(WORKERS) for c in range(CYCLES))
    received = [event for events, _ in results for event in events]
    received += list(server.events())
    assert sorted(event.data for event in received) == tokens
    # A frame is written whole or not at all.
    sent = [frames(wire) for _, wire in results] + [frames(server.data_to_send())]
    assert sorted(payload.decode() for part in sent for _, payload in part) == tokens


def _resize_until(stop: Event, buffer: bytearray, snapshots: list[bytes]) -> list[int]:
    # An export blocks resizing, so each swap lands between two reads and a
    # reader copies exactly one snapshot; a refused swap is retried.
    swaps = [0]
    while not stop.is_set():
        for snapshot in snapshots:
            try:
                buffer[:] = snapshot
            except BufferError:
                continue
            swaps[0] += 1
    return swaps


@free_threaded_only
def test_receive_data_copies_a_bytearray_another_thread_resizes(
    frame: Callable[..., bytes],
) -> None:
    payloads = [b"b" * length for length in (1, 7, 64, 500, 3000)]
    snapshots = [frame(0x82, payload) for payload in payloads]
    buffer = bytearray(snapshots[0])
    stop = Event()
    swaps: list[int] = []
    mutator = Thread(
        target=lambda: swaps.extend(_resize_until(stop, buffer, snapshots))
    )
    mutator.start()
    try:
        for _ in range(300):
            server = wsrs.Connection(wsrs.Role.SERVER)
            server.receive_data(buffer)
            (event,) = list(server.events())
            assert isinstance(event, wsrs.Binary)
            assert event.data in payloads
    finally:
        stop.set()
        mutator.join()
    assert swaps[0] > 0


@free_threaded_only
def test_send_binary_copies_a_bytearray_another_thread_resizes(
    frames: Callable[[bytes], list[tuple[int, bytes]]],
) -> None:
    payloads = [b"b" * length for length in (1, 7, 64, 500, 3000, 70000)]
    buffer = bytearray(payloads[0])
    stop = Event()
    swaps: list[int] = []
    mutator = Thread(target=lambda: swaps.extend(_resize_until(stop, buffer, payloads)))
    mutator.start()
    try:
        for _ in range(300):
            client = wsrs.Connection(wsrs.Role.CLIENT)
            client.send_binary(buffer)
            client.send_ping(buffer[:100])
            # The length in the header and the payload come from one snapshot.
            (first, payload), (_, ping) = frames(client.data_to_send())
            assert first == 0x82
            assert payload in payloads
            assert ping == b"b" * len(ping)
    finally:
        stop.set()
        mutator.join()
    assert swaps[0] > 0
